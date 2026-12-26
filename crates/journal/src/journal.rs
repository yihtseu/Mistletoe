//! Signed, revision-checked governance journal. One writer per organization
//! deployment; this is deliberately not a Byzantine consensus implementation.
use crate::{
    Error, Identity, Result,
    governance::{Action, State},
    protocol::digest,
};
use serde::{Deserialize, Serialize};
use state::Domain;
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub use crate::protocol::{GOVERNANCE_PROTOCOL as PROTOCOL, JsonFrame};
/// Upper bound for a signed one-shot command, independent of permanent membership.
pub const MAX_COMMAND_TTL_MS: u64 = 5 * 60 * 1000;

pub(crate) fn valid_expiry(expires: u64, now: u64) -> bool {
    expires
        .checked_sub(now)
        .is_some_and(|ttl| ttl <= MAX_COMMAND_TTL_MS)
}

pub const MAX_SNAPSHOT: usize = 8 * 1024 * 1024;
pub use crate::protocol::GOVERNANCE_TRUSTED_DOMAIN as TRUSTED_DOMAIN;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct Command<D: Domain> {
    pub revision: u64,
    pub expires_ms: u64,
    pub action: Action<D>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedCommand {
    pub payload: Vec<u8>,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    identity: TrustHistory,
    version: u8,
    previous: String,
    command: SignedCommand,
    time_ms: u64,
    state_hash: String,
}

// The active tail stays at the configured journal path. Its first signed
// revision identifies exactly which immutable segments are needed on replay.
const SEGMENT_ENTRIES: usize = 32;
const MAX_SEGMENT_BYTES: usize = 64 * 1024 * 1024;

fn segment_path(path: &Path, first_revision: u64) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{first_revision}.audit"));
    PathBuf::from(name)
}

fn read_segment(path: &Path) -> Result<Vec<Entry>> {
    if path.metadata()?.len() > MAX_SEGMENT_BYTES as u64 {
        return Err(Error::Capacity);
    }
    let entries: Vec<Entry> =
        serde_json::from_slice(&std::fs::read(path)?).map_err(Error::protocol)?;
    if entries.is_empty() || entries.len() > SEGMENT_ENTRIES {
        return Err(Error::protocol("invalid audit segment length"));
    }
    Ok(entries)
}

fn publish(parent: &Path, path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| Error::Io(e.error))?;
    Ok(())
}

pub struct Journal<D: Domain> {
    namespace: protocol::Namespace,
    path: PathBuf,
    _lock: File,
    entries: Vec<Entry>,
    genesis: State<D>,
    state: State<D>,
    genesis_hash: String,
    trust: Option<std::sync::Arc<identity::trust::TrustState>>,
    projection: Option<crate::governance::Projection>,
    events: tokio::sync::watch::Sender<crate::events::Event>,
}

impl<D: Domain> Journal<D> {
    pub fn open_with_namespace(
        path: impl AsRef<Path>,
        genesis: State<D>,
        namespace: protocol::Namespace,
    ) -> Result<Self> {
        namespace.validate()?;
        let path = path.as_ref().to_path_buf();
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path.with_extension("lock"))?;
        lock.try_lock().map_err(Error::protocol)?;
        let genesis_hash = digest(&serde_json::to_vec(&genesis).map_err(Error::protocol)?);
        let entries = if path.try_exists()? {
            read_segment(&path)?
        } else {
            Vec::new()
        };
        let tail_revision = match entries.first() {
            Some(first) => {
                first
                    .command
                    .verify_with_namespace::<D>(&namespace)?
                    .1
                    .command
                    .revision
            }
            None => genesis.revision,
        };
        let mut state = genesis.clone();
        let mut trust = None;
        let mut projection = None;
        let mut previous = genesis_hash.clone();
        loop {
            let archived;
            let segment = if state.revision < tail_revision {
                archived = read_segment(&segment_path(&path, state.revision))?;
                &archived
            } else {
                &entries
            };
            let at_tail = state.revision == tail_revision;
            for entry in segment {
                if entry.previous != previous {
                    return Err(Error::protocol("journal chain mismatch"));
                }
                {
                    let history = &entry.identity;
                    advance_identity(&state, &mut trust, history, &namespace)?;
                    let (actor, bound) = entry.command.verify_with_namespace::<D>(&namespace)?;
                    let identity = trust.as_ref().ok_or(Error::Denied)?;
                    if bound.genesis != genesis_hash
                        || bound.previous != previous
                        || bound.identity != *identity.checkpoint()
                        || !valid_expiry(bound.command.expires_ms, entry.time_ms)
                    {
                        return Err(Error::Denied);
                    }
                    state.apply_cached(
                        &actor,
                        bound.command.revision,
                        entry.time_ms,
                        bound.command.action,
                        identity,
                        &mut projection,
                    )?;
                }
                if entry.version != 1 {
                    return Err(Error::protocol("unsupported journal version"));
                }
                if digest(&serde_json::to_vec(&state).map_err(Error::protocol)?) != entry.state_hash
                {
                    return Err(Error::protocol("journal state mismatch"));
                }
                previous = digest(&serde_json::to_vec(entry).map_err(Error::protocol)?);
            }
            if at_tail {
                break;
            }
            if state.revision > tail_revision {
                return Err(Error::protocol("audit segments overlap"));
            }
        }
        let (events, _) = tokio::sync::watch::channel(crate::events::Event {
            revision: state.revision,
            state_hash: digest(&serde_json::to_vec(&state).map_err(Error::protocol)?),
            resync: true,
        });
        Ok(Self {
            namespace,
            trust,
            projection,
            events,
            path,
            _lock: lock,
            entries,
            genesis,
            state,
            genesis_hash,
        })
    }
    pub fn namespace(&self) -> &protocol::Namespace {
        &self.namespace
    }
    pub fn watch(&self) -> tokio::sync::watch::Receiver<crate::events::Event> {
        self.events.subscribe()
    }
    pub fn genesis_hash(&self) -> &str {
        &self.genesis_hash
    }
    pub fn genesis(&self) -> &State<D> {
        &self.genesis
    }
    pub fn state(&self) -> &State<D> {
        &self.state
    }
    fn commit(&mut self, entry: Entry, next: State<D>) -> Result<()> {
        let mut entries = Vec::new();
        if self.entries.len() < SEGMENT_ENTRIES {
            entries.clone_from(&self.entries);
        }
        entries.push(entry);
        let mut bytes = serde_json::to_vec(&entries).map_err(Error::protocol)?;
        if bytes.len() > MAX_SEGMENT_BYTES && entries.len() > 1 {
            entries.drain(..entries.len() - 1);
            bytes = serde_json::to_vec(&entries).map_err(Error::protocol)?;
        }
        if bytes.len() > MAX_SEGMENT_BYTES {
            return Err(Error::Capacity);
        }
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if entries.len() == 1 && !self.entries.is_empty() {
            // Persist the old tail before replacing it. A crash before the
            // replacement leaves an unreferenced copy, safe to overwrite.
            let start = self.state.revision - self.entries.len() as u64;
            let prior = serde_json::to_vec(&self.entries).map_err(Error::protocol)?;
            publish(parent, &segment_path(&self.path, start), &prior)?;
            #[cfg(unix)]
            File::open(parent)?.sync_all()?;
        }
        publish(parent, &self.path, &bytes)?;
        // Rename is the logical commit point. Keep memory consistent even when the
        // subsequent directory fsync reports uncertain crash durability.
        self.entries = entries;
        self.state = next;
        self.events.send_replace(crate::events::Event {
            revision: self.state.revision,
            state_hash: digest(&serde_json::to_vec(&self.state).map_err(Error::protocol)?),
            resync: false,
        });
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum Request {
    Genesis,
    Snapshot,
    Execute {
        command: SignedCommand,
        history: TrustHistory,
    },
}

#[derive(Serialize, Deserialize)]
#[doc(hidden)]
pub struct Exchange {
    pub genesis_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<crate::protocol::McpEnvelope>,
    #[serde(flatten)]
    pub request: Request,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SnapshotProof {
    /// Observation time supplied by the authenticated authority, independent of ledger writes.
    pub observed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<crate::protocol::TrustCheckpoint>,
    pub genesis_hash: String,
    pub state_hash: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct Response<D: Domain> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_view: Option<state::governance::IdentityPresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis: Option<State<D>>,
    pub state: Option<State<D>>,
    pub error: Option<String>,
    pub error_code: Option<protocol::ClientErrorCode>,
    pub proof: Option<SnapshotProof>,
}

impl<D: Domain> Response<D> {
    #[doc(hidden)]
    pub fn snapshot(state: State<D>, genesis_hash: &str) -> Result<Self> {
        let state_hash = digest(&serde_json::to_vec(&state).map_err(Error::protocol)?);
        Ok(Self {
            identity_view: None,
            genesis: None,
            state: Some(state),
            error: None,
            error_code: None,
            proof: Some(SnapshotProof {
                observed_ms: now_ms()?,
                head: None,
                identity: None,
                genesis_hash: genesis_hash.into(),
                state_hash,
            }),
        })
    }
    #[doc(hidden)]
    pub fn genesis(genesis: State<D>) -> Self {
        // The caller has no pinned hash yet; local digest recomputation is the pin.
        Self {
            identity_view: None,
            genesis: Some(genesis),
            state: None,
            error: None,
            error_code: None,
            proof: None,
        }
    }
    #[doc(hidden)]
    pub fn rejected(error: Error) -> Self {
        Self {
            identity_view: None,
            genesis: None,
            state: None,
            error_code: Some(error.failure().code),
            error: Some(error.to_string()),
            proof: None,
        }
    }
    /// Integrity and deployment binding over an authenticated authority connection.
    /// This is not a Byzantine validity proof or a substitute for journal replay.
    pub fn verify(&self, genesis_hash: &str) -> Result<()> {
        match (&self.genesis, &self.state, &self.error, &self.proof) {
            (None, Some(state), None, Some(proof))
                if proof.genesis_hash == genesis_hash
                    && proof.state_hash
                        == digest(&serde_json::to_vec(state).map_err(Error::protocol)?) =>
            {
                Ok(())
            }
            (None, None, Some(_), None) => Ok(()),
            _ => Err(Error::Denied),
        }
    }
}

pub fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(Error::protocol)?
        .as_millis()
        .try_into()
        .map_err(Error::protocol)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustHistory {
    pub genesis: crate::protocol::TrustGenesis,
    pub records: Vec<crate::protocol::TrustRecord>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(bound = "", deny_unknown_fields)]
pub struct TrustedCommand<D: Domain> {
    pub genesis: String,
    pub previous: String,
    pub identity: crate::protocol::TrustCheckpoint,
    pub command: Command<D>,
}
impl SignedCommand {
    pub fn sign_with_namespace<D: Domain>(
        identity: &Identity,
        command: TrustedCommand<D>,
        namespace: &protocol::Namespace,
    ) -> Result<Self> {
        namespace.validate()?;
        let payload = serde_json::to_vec(&command).map_err(Error::protocol)?;
        let signature = identity
            .sign(&[namespace.governance_trusted_domain().as_slice(), &payload].concat())?;
        Ok(Self {
            payload,
            signature,
            public_key: identity.public_key().to_bytes(),
        })
    }
    pub fn verify_with_namespace<D: Domain>(
        &self,
        namespace: &protocol::Namespace,
    ) -> Result<(String, TrustedCommand<D>)> {
        namespace.validate()?;
        if self.payload.len() > crate::protocol::MAX_FRAME {
            return Err(Error::Capacity);
        }
        let key = identity::PublicKey::from_bytes(&self.public_key).map_err(|_| Error::Denied)?;
        if !key.verify(
            &[
                namespace.governance_trusted_domain().as_slice(),
                &self.payload,
            ]
            .concat(),
            &self.signature,
        ) {
            return Err(Error::Denied);
        }
        Ok((
            key.to_peer_id().to_string(),
            serde_json::from_slice(&self.payload).map_err(Error::protocol)?,
        ))
    }
}
fn advance_identity<D: Domain>(
    state: &State<D>,
    trust: &mut Option<std::sync::Arc<identity::trust::TrustState>>,
    history: &TrustHistory,
    namespace: &protocol::Namespace,
) -> Result<()> {
    let binding = &state.core.identity;
    let current = match trust {
        Some(existing) => {
            if identity::trust::TrustState::genesis_digest(&history.genesis)? != binding.genesis {
                return Err(Error::Denied);
            }
            existing
        }
        None => trust.insert(std::sync::Arc::new(
            identity::trust::TrustState::new_with_namespace(
                &history.genesis,
                &binding.genesis,
                namespace.clone(),
            )?,
        )),
    };
    if !history.records.is_empty() {
        let state = std::sync::Arc::make_mut(current);
        for record in &history.records {
            state.apply(record)?;
        }
    }
    Ok(())
}
impl<D: Domain> Journal<D> {
    pub fn head(&self) -> Result<String> {
        self.entries
            .last()
            .map(|entry| {
                serde_json::to_vec(entry)
                    .map(|b| digest(&b))
                    .map_err(Error::protocol)
            })
            .unwrap_or_else(|| Ok(self.genesis_hash.clone()))
    }
    pub fn identity_checkpoint(&self) -> Option<&crate::protocol::TrustCheckpoint> {
        self.trust.as_ref().map(|s| s.checkpoint())
    }
    pub fn snapshot(&self) -> Result<Response<D>> {
        let mut response = Response::snapshot(self.state.clone(), &self.genesis_hash)?;
        if let Some(proof) = &mut response.proof {
            proof.head = Some(self.head()?);
            proof.identity = self.identity_checkpoint().cloned();
        }
        Ok(response)
    }
    pub fn execute(
        &mut self,
        command: SignedCommand,
        history: TrustHistory,
        current: &identity::trust::TrustState,
        now: u64,
    ) -> Result<()> {
        let (actor, bound) = command.verify_with_namespace::<D>(&self.namespace)?;
        if bound.genesis != self.genesis_hash || !valid_expiry(bound.command.expires_ms, now) {
            return Err(Error::Denied);
        }
        if bound.previous != self.head()? {
            return Err(Error::Conflict);
        }
        let mut trust = self.trust.clone();
        advance_identity(&self.state, &mut trust, &history, &self.namespace)?;
        let trust = trust.ok_or(Error::Denied)?;
        if trust.checkpoint() != current.checkpoint() || bound.identity != *trust.checkpoint() {
            return Err(Error::Denied);
        }
        let next = self.state.transition_cached(
            &actor,
            bound.command.revision,
            now,
            bound.command.action,
            &trust,
            &mut self.projection,
        )?;
        if serde_json::to_vec(&next).map_err(Error::protocol)?.len() > MAX_SNAPSHOT - 1024 {
            return Err(Error::Capacity);
        }
        let entry = Entry {
            version: 1,
            previous: self.head()?,
            command,
            time_ms: now,
            state_hash: digest(&serde_json::to_vec(&next).map_err(Error::protocol)?),
            identity: history,
        };
        let revision = next.revision;
        let result = self.commit(entry, next);
        if self.state.revision == revision {
            self.trust = Some(trust);
        }
        result
    }
}

#[cfg(test)]
mod expiry_tests {
    use super::{MAX_COMMAND_TTL_MS, valid_expiry};
    #[test]
    fn commands_have_bounded_lifetimes_without_overflow() {
        assert!(!valid_expiry(9, 10));
        assert!(valid_expiry(10, 10));
        assert!(valid_expiry(10 + MAX_COMMAND_TTL_MS, 10));
        assert!(!valid_expiry(11 + MAX_COMMAND_TTL_MS, 10));
        assert!(!valid_expiry(u64::MAX, 10));
        assert!(valid_expiry(u64::MAX, u64::MAX));
    }
}
