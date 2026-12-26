// Domain errors are converted at the OpenRaft storage boundary.
use crate::consensus::{
    Applied, MAX_RAFT_SNAPSHOT, TypeConfig,
    wal::{self, Wal},
};
use crate::{
    governance::State,
    trust::{TrustLog, TrustReader},
};
use identity::trust::TrustState;
use openraft::storage::{LogFlushed, RaftLogStorage, RaftStateMachine};
use openraft::{
    Entry, EntryPayload, LogId, LogState, RaftLogReader, RaftSnapshotBuilder, Snapshot,
    SnapshotMeta, StorageError, StorageIOError, StoredMembership, Vote,
};
use serde::{Deserialize, Serialize};
use state::Domain;
use std::{
    collections::BTreeMap,
    fmt::Debug,
    fs::{File, OpenOptions},
    io::Cursor,
    ops::RangeBounds,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::Mutex;
type R<T> = Result<T, StorageError<u64>>;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct Machine<D: Domain> {
    pub applied: Option<LogId<u64>>,
    pub membership: StoredMembership<u64, super::Peer>,
    pub state: State<D>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<IdentityHead>,
    #[serde(skip)]
    verified: Verified,
    pub audit: Audit<D>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(bound = "", deny_unknown_fields)]
pub struct Audit<D: Domain> {
    pub baseline: State<D>,
    pub records: Vec<super::Replicated>,
    #[serde(skip)]
    encoded_records: usize,
}
fn state_hash<D: Domain>(state: &State<D>) -> crate::Result<String> {
    Ok(crate::protocol::digest(
        &serde_json::to_vec(state).map_err(crate::Error::protocol)?,
    ))
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
enum IdentityHead {
    Pinned(protocol::TrustCheckpoint),
    // Old v2 snapshots stored a redundant history. Compare it against the
    // independently replayed audit once, then write only the checkpoint.
    Legacy(crate::journal::TrustHistory),
}

#[derive(Clone, Debug, Default)]
struct Verified {
    trust: Option<Arc<TrustState>>,
    projection: Option<crate::governance::Projection>,
    // Latest external prefix needed to restore this snapshot.
    required: Option<protocol::TrustCheckpoint>,
}

struct Prepared<D: Domain> {
    next: State<D>,
    verified: Verified,
    records: usize,
}

impl<D: Domain> Machine<D> {
    fn initial(baseline: State<D>) -> Self {
        Self {
            applied: None,
            membership: StoredMembership::default(),
            state: baseline.clone(),
            identity: None,
            verified: Verified::default(),
            audit: Audit {
                baseline,
                records: Vec::new(),
                encoded_records: 0,
            },
        }
    }

    fn decode_snapshot(
        data: &[u8],
        meta: &SnapshotMeta<u64, super::Peer>,
        cluster: &str,
        namespace: &protocol::Namespace,
        source: Option<&TrustReader>,
    ) -> crate::Result<Self> {
        if data.len() > MAX_RAFT_SNAPSHOT {
            return Err(crate::Error::Capacity);
        }
        let mut machine: Self = serde_json::from_slice(data).map_err(crate::Error::protocol)?;
        if machine.applied != meta.last_log_id || machine.membership != meta.last_membership {
            return Err(crate::Error::protocol("snapshot metadata mismatch"));
        }
        machine.validate(cluster, namespace, source)?;
        Ok(machine)
    }

    // Replay can take seconds. Compare against the currently installed prefix
    // under the store lock immediately before publishing the new generation.
    fn check_extension(&self, current: &Self) -> crate::Result<()> {
        let old = &current.audit;
        if self.applied < current.applied
            || self.audit.baseline != old.baseline
            || self.audit.records.len() < old.records.len()
        {
            return Err(crate::Error::Denied);
        }
        // Bound comparison memory to a pair of records even for large audits.
        for (incoming, previous) in self.audit.records.iter().zip(&old.records) {
            if serde_json::to_vec(incoming).map_err(crate::Error::protocol)?
                != serde_json::to_vec(previous).map_err(crate::Error::protocol)?
            {
                return Err(crate::Error::Denied);
            }
        }
        Ok(())
    }

    fn advance(
        &self,
        delta: &crate::journal::TrustHistory,
        target: &protocol::TrustCheckpoint,
        namespace: &protocol::Namespace,
        source: Option<&TrustReader>,
    ) -> crate::Result<Arc<TrustState>> {
        use crate::Error;
        let pin = &self.state.core.identity.genesis;
        if &target.genesis != pin || TrustState::genesis_digest(&delta.genesis)? != *pin {
            return Err(Error::Denied);
        }
        let mut trust = match &self.verified.trust {
            Some(trust) => Arc::clone(trust),
            None => Arc::new(TrustState::new_with_namespace(
                &delta.genesis,
                pin,
                namespace.clone(),
            )?),
        };
        if !delta.records.is_empty() {
            let next = Arc::make_mut(&mut trust);
            for record in &delta.records {
                next.apply(record)?;
            }
        } else if target.sequence > trust.checkpoint().sequence {
            // A signed forward reference requires the exact prefix on this voter.
            // Missing data is a storage failure, never a different command result.
            let log = source.ok_or(Error::AuthorityUnavailable)?;
            let from = trust.checkpoint().clone();
            if !log.has_checkpoint(&from) || !log.has_checkpoint(target) {
                return Err(Error::AuthorityUnavailable);
            }
            let current = log.current()?;
            if current.checkpoint() == target {
                trust = current;
            } else {
                let next = Arc::make_mut(&mut trust);
                log.visit_range(Some(&from), target, |record| next.apply(record))
                    .map_err(|_| Error::AuthorityUnavailable)?;
            }
        }
        if trust.checkpoint() != target {
            return Err(Error::Denied);
        }
        Ok(trust)
    }

    fn prepare(
        &self,
        request: &super::Replicated,
        cluster: &str,
        namespace: &protocol::Namespace,
        source: Option<&TrustReader>,
    ) -> crate::Result<Prepared<D>> {
        use crate::Error;
        if request.cluster != cluster {
            return Err(Error::Denied);
        }
        let (actor, bound) = request.command.verify_with_namespace::<D>(namespace)?;
        if bound.genesis != cluster
            || !crate::journal::valid_expiry(bound.command.expires_ms, request.time_ms)
        {
            return Err(Error::Denied);
        }
        if bound.previous != state_hash(&self.state)? {
            return Err(Error::Conflict);
        }
        let request_len = encoded_len(request)?;
        if request_len > crate::journal::MAX_SNAPSHOT - 1024 {
            return Err(Error::Capacity);
        }
        let trust = self.advance(&request.identity, &bound.identity, namespace, source)?;
        let required = if request.identity.records.is_empty()
            && bound.identity.sequence
                > self
                    .verified
                    .trust
                    .as_ref()
                    .map_or(0, |s| s.checkpoint().sequence)
        {
            Some(bound.identity.clone())
        } else {
            self.verified.required.clone()
        };
        let mut projection = self.verified.projection.clone();
        let next = self.state.transition_cached(
            &actor,
            bound.command.revision,
            request.time_ms,
            bound.command.action,
            &trust,
            &mut projection,
        )?;
        let state_size = encoded_len(&next)?;
        let records = self.audit.encoded_records + request_len + 1;
        let snapshot =
            state_size + encoded_len(&bound.identity)? + encoded_len(&self.audit.baseline)?;
        if state_size > crate::journal::MAX_SNAPSHOT - 1024
            || snapshot > MAX_MACHINE - 1024 * 1024
            || snapshot + records > MAX_RAFT_SNAPSHOT - 1024 * 1024
        {
            return Err(Error::Capacity);
        }
        Ok(Prepared {
            next,
            verified: Verified {
                trust: Some(trust),
                projection,
                required,
            },
            records,
        })
    }

    fn apply_request(
        &mut self,
        request: &super::Replicated,
        cluster: &str,
        namespace: &protocol::Namespace,
        source: Option<&TrustReader>,
    ) -> crate::Result<()> {
        let prepared = self.prepare(request, cluster, namespace, source)?;
        self.audit.encoded_records = prepared.records;
        self.audit.records.push(request.clone());
        self.state = prepared.next;
        self.verified = prepared.verified;
        self.identity = self
            .verified
            .trust
            .as_ref()
            .map(|s| IdentityHead::Pinned(s.checkpoint().clone()));
        Ok(())
    }
    fn validate(
        &mut self,
        cluster: &str,
        namespace: &protocol::Namespace,
        source: Option<&TrustReader>,
    ) -> crate::Result<()> {
        let audit = &self.audit;
        if state_hash(&audit.baseline)? != cluster {
            return Err(crate::Error::Denied);
        }
        let mut replay = Self::initial(audit.baseline.clone());
        for request in &audit.records {
            // Rebuild both caches without duplicating the retained audit.
            let prepared = replay.prepare(request, cluster, namespace, source)?;
            replay.state = prepared.next;
            replay.verified = prepared.verified;
            replay.audit.encoded_records = prepared.records;
        }
        let head = replay.verified.trust.as_ref().map(|t| t.checkpoint());
        let matched = match (&self.identity, head) {
            (None, None) => true,
            (Some(IdentityHead::Pinned(pin)), Some(actual)) => pin == actual,
            (Some(IdentityHead::Legacy(old)), Some(actual)) => {
                old.records.len() as u64 == actual.sequence
                    && audit
                        .records
                        .first()
                        .is_some_and(|r| r.identity.genesis == old.genesis)
                    && old
                        .records
                        .iter()
                        .eq(audit.records.iter().flat_map(|r| &r.identity.records))
            }
            _ => false,
        };
        if replay.state != self.state || !matched {
            return Err(crate::Error::Denied);
        }
        self.identity = head.cloned().map(IdentityHead::Pinned);
        self.verified = replay.verified;
        self.audit.encoded_records = replay.audit.encoded_records;
        Ok(())
    }
}
fn encoded_len(value: &impl Serialize) -> crate::Result<usize> {
    Ok(serde_json::to_vec(value)
        .map_err(crate::Error::protocol)?
        .len())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    namespace: protocol::Namespace,
    version: u8,
    genesis: String,
    generation: String,
    vote: Option<Vote<u64>>,
    committed: Option<LogId<u64>>,
    purged: Option<LogId<u64>>,
    logs: BTreeMap<u64, Entry<TypeConfig>>,
    segments: Vec<String>,
    snapshot: Option<(SnapshotMeta<u64, super::Peer>, String)>,
}

#[derive(Serialize, Deserialize)]
enum Change {
    Vote(Vote<u64>),
    Commit(Option<LogId<u64>>),
    Append(Vec<Entry<TypeConfig>>),
    Truncate(LogId<u64>),
    Purge(LogId<u64>),
    Apply(Vec<Entry<TypeConfig>>),
}

struct Disk<D: Domain> {
    image: Checkpoint,
    machine: Machine<D>,
    wal: Wal,
}

fn sidecar(path: &Path, generation: &str, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{generation}.{suffix}"));
    PathBuf::from(name)
}

fn read_bounded(path: &Path, limit: usize) -> crate::Result<Vec<u8>> {
    if path.metadata()?.len() > limit as u64 {
        return Err(crate::Error::Capacity);
    }
    Ok(std::fs::read(path)?)
}

const SEGMENT_RECORDS: usize = 128;
const MAX_MACHINE: usize = 16 * 1024 * 1024;
const MAX_CHECKPOINT: usize = 64 * 1024 * 1024;

impl Checkpoint {
    fn load_machine<D: Domain>(&self, path: &Path) -> crate::Result<Machine<D>> {
        let (_, hash) = self.snapshot.as_ref().ok_or(crate::Error::Denied)?;
        let data = read_bounded(&sidecar(path, &self.generation, "snapshot"), MAX_MACHINE)?;
        if &protocol::digest(&data) != hash {
            return Err(crate::Error::Denied);
        }
        let mut machine: Machine<D> =
            serde_json::from_slice(&data).map_err(crate::Error::protocol)?;
        if !machine.audit.records.is_empty() {
            return Err(crate::Error::Denied);
        }
        let mut remaining = MAX_RAFT_SNAPSHOT - data.len();
        for hash in &self.segments {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(crate::Error::Denied);
            }
            let data = read_bounded(&sidecar(path, hash, "audit"), remaining)?;
            remaining -= data.len();
            if &protocol::digest(&data) != hash {
                return Err(crate::Error::Denied);
            }
            let records: Vec<super::Replicated> =
                serde_json::from_slice(&data).map_err(crate::Error::protocol)?;
            if records.is_empty() || records.len() > SEGMENT_RECORDS {
                return Err(crate::Error::Denied);
            }
            machine.audit.records.extend(records);
        }
        Ok(machine)
    }

    // Only the last partial segment can change. Completed segments are
    // immutable and shared by successive snapshot generations.
    fn split_machine<D: Domain>(
        &mut self,
        path: &Path,
        machine: &mut Machine<D>,
    ) -> crate::Result<Vec<u8>> {
        let records = std::mem::take(&mut machine.audit.records);
        let snapshot = serde_json::to_vec(&machine).map_err(crate::Error::protocol);
        machine.audit.records = records;
        let snapshot = snapshot?;
        if snapshot.len() > MAX_MACHINE {
            return Err(crate::Error::Capacity);
        }
        let mut remaining = MAX_RAFT_SNAPSHOT - snapshot.len();
        self.segments.clear();
        for segment in machine.audit.records.chunks(SEGMENT_RECORDS) {
            let bytes = serde_json::to_vec(segment).map_err(crate::Error::protocol)?;
            remaining = remaining
                .checked_sub(bytes.len())
                .ok_or(crate::Error::Capacity)?;
            let hash = protocol::digest(&bytes);
            let target = sidecar(path, &hash, "audit");
            if !target.try_exists()? {
                wal::persist(&target, &bytes)?;
            } else if read_bounded(&target, bytes.len())? != bytes {
                return Err(crate::Error::Denied);
            }
            self.segments.push(hash);
        }
        Ok(snapshot)
    }

    // Both sidecars must be durable before the atomic manifest replacement.
    // If interrupted before replacement, the previous generation still opens.
    fn persist(&self, path: &Path, snapshot: Option<&[u8]>) -> crate::Result<Wal> {
        let bytes = serde_json::to_vec(self).map_err(crate::Error::protocol)?;
        if bytes.len() > MAX_CHECKPOINT {
            return Err(crate::Error::Capacity);
        }
        if let Some(data) = snapshot {
            wal::persist(&sidecar(path, &self.generation, "snapshot"), data)?;
        }
        let file = wal::persist(&sidecar(path, &self.generation, "wal"), &[])?;
        wal::sync_directory(path)?;
        wal::persist(path, &bytes)?;
        Ok(Wal::new(file, protocol::digest(&bytes)))
    }
}

impl<D: Domain> Disk<D> {
    fn checkpoint(
        &mut self,
        path: &Path,
        meta: SnapshotMeta<u64, super::Peer>,
        mut incoming: Option<Machine<D>>,
    ) -> crate::Result<()> {
        let mut next = self.image.clone();
        next.generation = uuid::Uuid::new_v4().to_string();
        let data = next.split_machine(path, incoming.as_mut().unwrap_or(&mut self.machine))?;
        next.snapshot = Some((meta, protocol::digest(&data)));
        self.wal = next.persist(path, Some(&data))?;
        let previous = std::mem::replace(&mut self.image, next);
        if let Some(machine) = incoming {
            self.machine = machine;
        }
        wal::sync_directory(path)?;
        // Stale generations are ignored on restart, even if deletion fails.
        if let Some(last) = previous.segments.last()
            && !self.image.segments.contains(last)
        {
            let _ = std::fs::remove_file(sidecar(path, last, "audit"));
        }
        for suffix in ["wal", "snapshot"] {
            let _ = std::fs::remove_file(sidecar(path, &previous.generation, suffix));
        }
        Ok(())
    }
}

fn apply_change<D: Domain>(
    image: &mut Checkpoint,
    machine: &mut Machine<D>,
    change: Change,
    namespace: &protocol::Namespace,
    source: Option<&TrustReader>,
) -> crate::Result<Vec<Applied>> {
    let mut results = Vec::new();
    match change {
        Change::Vote(vote) => image.vote = Some(vote),
        Change::Commit(value) => image.committed = value,
        Change::Append(entries) => {
            for entry in entries {
                image.logs.insert(entry.log_id.index, entry);
            }
        }
        Change::Truncate(id) => image.logs.retain(|index, _| *index < id.index),
        Change::Purge(id) => {
            image.purged = Some(id);
            image.logs.retain(|index, _| *index > id.index);
        }
        Change::Apply(entries) => {
            for entry in entries {
                let mut error = None;
                match entry.payload {
                    EntryPayload::Blank => {}
                    EntryPayload::Membership(m) => {
                        machine.membership = StoredMembership::new(Some(entry.log_id), m)
                    }
                    EntryPayload::Normal(request) => {
                        if let Err(e) =
                            machine.apply_request(&request, &image.genesis, namespace, source)
                        {
                            if matches!(e, crate::Error::AuthorityUnavailable) {
                                return Err(e);
                            }
                            error = Some(e.to_string());
                        }
                    }
                }
                machine.applied = Some(entry.log_id);
                results.push(Applied {
                    revision: machine.state.revision,
                    error,
                });
            }
        }
    }
    Ok(results)
}
#[derive(Clone)]
pub struct Store<D: Domain> {
    namespace: protocol::Namespace,
    inner: Arc<Mutex<Disk<D>>>,
    source: Option<TrustReader>,
    path: Arc<PathBuf>,
    _lock: Arc<File>,
    events: tokio::sync::watch::Sender<crate::events::Event>,
}
fn io(error: impl std::error::Error + 'static) -> StorageError<u64> {
    StorageIOError::write_state_machine(&error).into()
}
impl<D: Domain> Store<D> {
    pub fn open_with_namespace(
        path: &Path,
        genesis: State<D>,
        namespace: protocol::Namespace,
    ) -> crate::Result<Self> {
        Self::open_inner(path, genesis, namespace, None)
    }
    /// Open a voter with its locally authenticated segmented identity log.
    pub async fn open_with_log(
        path: &Path,
        genesis: State<D>,
        namespace: protocol::Namespace,
        source: Arc<Mutex<TrustLog>>,
    ) -> crate::Result<Self> {
        let reader = source.lock().await.reader.clone();
        Self::open_inner(path, genesis, namespace, Some(&reader))
    }
    pub fn has_identity_prefix(&self, pin: &protocol::TrustCheckpoint) -> bool {
        self.source
            .as_ref()
            .is_some_and(|log| log.has_checkpoint(pin))
    }
    fn open_inner(
        path: &Path,
        genesis: State<D>,
        namespace: protocol::Namespace,
        source: Option<&TrustReader>,
    ) -> crate::Result<Self> {
        namespace.validate()?;
        if let Some(log) = source
            && (!log.current()?.namespace().same_signing_domain(&namespace)
                || log.current()?.checkpoint().genesis != genesis.core.identity.genesis)
        {
            return Err(crate::Error::Denied);
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options.open(path.with_extension("lock"))?;
        lock.try_lock()
            .map_err(|e| crate::Error::Protocol(e.to_string()))?;
        let hash = crate::protocol::digest(
            &serde_json::to_vec(&genesis).map_err(|e| crate::Error::Protocol(e.to_string()))?,
        );
        let initial = || Machine::initial(genesis.clone());
        let disk = if path.try_exists()? {
            let bytes = read_bounded(path, MAX_CHECKPOINT)?;
            let image: Checkpoint =
                serde_json::from_slice(&bytes).map_err(crate::Error::protocol)?;
            if image.version != 2
                || !image.namespace.same_signing_domain(&namespace)
                || image.genesis != hash
                || uuid::Uuid::parse_str(&image.generation).is_err()
            {
                return Err(crate::Error::Denied);
            }
            let machine = if let Some((meta, _)) = &image.snapshot {
                let mut machine: Machine<D> = image.load_machine(path)?;
                if machine.applied != meta.last_log_id || machine.membership != meta.last_membership
                {
                    return Err(crate::Error::Denied);
                }
                machine.validate(&hash, &namespace, source)?;
                machine
            } else {
                initial()
            };
            let file = OpenOptions::new().read(true).write(true).open(sidecar(
                path,
                &image.generation,
                "wal",
            ))?;
            let mut disk = Disk {
                image,
                machine,
                wal: Wal::new(file, protocol::digest(&bytes)),
            };
            let Disk {
                image,
                machine,
                wal,
            } = &mut disk;
            wal.replay(|change| {
                apply_change(image, machine, change, &namespace, source)?;
                Ok(())
            })?;
            disk
        } else {
            let image = Checkpoint {
                namespace: namespace.clone(),
                version: 2,
                genesis: hash.clone(),
                generation: uuid::Uuid::new_v4().to_string(),
                vote: None,
                committed: None,
                purged: None,
                logs: BTreeMap::new(),
                segments: Vec::new(),
                snapshot: None,
            };
            let machine = initial();
            if encoded_len(&machine)? > MAX_MACHINE - 1024 * 1024 {
                return Err(crate::Error::Capacity);
            }
            let wal = image.persist(path, None)?;
            wal::sync_directory(path)?;
            Disk {
                image,
                machine,
                wal,
            }
        };
        let state_hash = crate::protocol::digest(
            &serde_json::to_vec(&disk.machine.state)
                .map_err(|e| crate::Error::Protocol(e.to_string()))?,
        );
        let (events, _) = tokio::sync::watch::channel(crate::events::Event {
            revision: disk.machine.state.revision,
            state_hash,
            resync: true,
        });
        Ok(Self {
            namespace,
            events,
            inner: Arc::new(Mutex::new(disk)),
            source: source.cloned(),
            path: Arc::new(path.to_owned()),
            _lock: Arc::new(lock),
        })
    }
    async fn update(&self, change: Change) -> crate::Result<Vec<Applied>> {
        let mut guard = self.inner.lock().await;
        let Disk {
            image,
            machine,
            wal,
        } = &mut *guard;
        if let Change::Purge(id) = &change
            && image.purged.is_some_and(|old| old > *id)
        {
            return Err(crate::Error::protocol("purge moved backwards"));
        }
        let revision = machine.state.revision;
        wal.append(&change)?;
        let result = apply_change(
            image,
            machine,
            change,
            &self.namespace,
            self.source.as_ref(),
        )?;
        if machine.state.revision != revision {
            self.notify(machine)?;
        }
        Ok(result)
    }
    fn notify(&self, machine: &Machine<D>) -> crate::Result<()> {
        self.events.send_replace(crate::events::Event {
            revision: machine.state.revision,
            state_hash: state_hash(&machine.state)?,
            resync: false,
        });
        Ok(())
    }
    pub fn watch(&self) -> tokio::sync::watch::Receiver<crate::events::Event> {
        self.events.subscribe()
    }
    pub async fn state(&self) -> State<D> {
        self.inner.lock().await.machine.state.clone()
    }
    /// Successful commands through a committed state revision. A follower
    /// behind that revision must catch up before serving an audit projection.
    /// Release the storage lock before inspecting any application payloads.
    pub async fn committed_commands(
        &self,
        revision: u64,
    ) -> crate::Result<Vec<crate::journal::SignedCommand>> {
        let disk = self.inner.lock().await;
        let audit = &disk.machine.audit;
        let count = revision
            .checked_sub(audit.baseline.revision)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(crate::Error::Conflict)?;
        Ok(audit
            .records
            .get(..count)
            .ok_or(crate::Error::Conflict)?
            .iter()
            .map(|request| request.command.clone())
            .collect())
    }
    pub async fn genesis(&self) -> State<D> {
        self.inner.lock().await.machine.audit.baseline.clone()
    }
    pub async fn preflight(&self, request: &super::Replicated) -> crate::Result<()> {
        let disk = self.inner.lock().await;
        disk.machine
            .prepare(
                request,
                &disk.image.genesis,
                &self.namespace,
                self.source.as_ref(),
            )
            .map(|_| ())
    }
    pub async fn response(&self) -> crate::Result<crate::journal::Response<D>> {
        let disk = self.inner.lock().await;
        let mut response =
            crate::journal::Response::snapshot(disk.machine.state.clone(), &disk.image.genesis)?;
        if let Some(proof) = &mut response.proof {
            proof.head = Some(proof.state_hash.clone());
            proof.identity = disk
                .machine
                .verified
                .trust
                .as_ref()
                .map(|s| s.checkpoint().clone());
        }
        Ok(response)
    }
    pub async fn cluster_id(&self) -> String {
        self.inner.lock().await.image.genesis.clone()
    }
}
impl<D: Domain> RaftLogReader<TypeConfig> for Store<D> {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + Send>(
        &mut self,
        range: RB,
    ) -> R<Vec<Entry<TypeConfig>>> {
        Ok(self
            .inner
            .lock()
            .await
            .image
            .logs
            .range(range)
            .map(|(_, e)| e.clone())
            .collect())
    }
}
impl<D: Domain> RaftLogStorage<TypeConfig> for Store<D> {
    type LogReader = Self;
    async fn get_log_state(&mut self) -> R<LogState<TypeConfig>> {
        let d = self.inner.lock().await;
        Ok(LogState {
            last_purged_log_id: d.image.purged,
            last_log_id: d
                .image
                .logs
                .last_key_value()
                .map(|(_, e)| e.log_id)
                .or(d.image.purged),
        })
    }
    async fn save_vote(&mut self, vote: &Vote<u64>) -> R<()> {
        self.update(Change::Vote(*vote))
            .await
            .map(|_| ())
            .map_err(io)
    }
    async fn read_vote(&mut self) -> R<Option<Vote<u64>>> {
        Ok(self.inner.lock().await.image.vote)
    }
    async fn save_committed(&mut self, value: Option<LogId<u64>>) -> R<()> {
        self.update(Change::Commit(value))
            .await
            .map(|_| ())
            .map_err(io)
    }
    async fn read_committed(&mut self) -> R<Option<LogId<u64>>> {
        Ok(self.inner.lock().await.image.committed)
    }
    async fn append<I>(&mut self, entries: I, callback: LogFlushed<TypeConfig>) -> R<()>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + Send,
        I::IntoIter: Send,
    {
        self.update(Change::Append(entries.into_iter().collect()))
            .await
            .map_err(io)?;
        callback.log_io_completed(Ok(()));
        Ok(())
    }
    async fn truncate(&mut self, id: LogId<u64>) -> R<()> {
        self.update(Change::Truncate(id))
            .await
            .map(|_| ())
            .map_err(io)
    }
    async fn purge(&mut self, id: LogId<u64>) -> R<()> {
        self.update(Change::Purge(id)).await.map(|_| ()).map_err(io)
    }
    async fn get_log_reader(&mut self) -> Self {
        self.clone()
    }
}
impl<D: Domain> RaftSnapshotBuilder<TypeConfig> for Store<D> {
    async fn build_snapshot(&mut self) -> R<Snapshot<TypeConfig>> {
        let mut d = self.inner.lock().await;
        let data = serde_json::to_vec(&d.machine).map_err(io)?;
        let meta = SnapshotMeta {
            last_log_id: d.machine.applied,
            last_membership: d.machine.membership.clone(),
            // A transport hint lets a lagging node defer transfer before
            // OpenRaft hands a snapshot to storage. validate() verifies it
            // independently from the signed commands on every install.
            snapshot_id: match &d.machine.verified.required {
                Some(pin) => format!(
                    "{}:{}",
                    uuid::Uuid::new_v4(),
                    serde_json::to_string(pin).map_err(io)?
                ),
                None => uuid::Uuid::new_v4().to_string(),
            },
        };
        d.checkpoint(&self.path, meta.clone(), None).map_err(io)?;
        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(data)),
        })
    }
}
impl<D: Domain> RaftStateMachine<TypeConfig> for Store<D> {
    type SnapshotBuilder = Self;
    async fn applied_state(
        &mut self,
    ) -> R<(Option<LogId<u64>>, StoredMembership<u64, super::Peer>)> {
        let d = self.inner.lock().await;
        Ok((d.machine.applied, d.machine.membership.clone()))
    }
    async fn apply<I>(&mut self, entries: I) -> R<Vec<Applied>>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + Send,
        I::IntoIter: Send,
    {
        self.update(Change::Apply(entries.into_iter().collect()))
            .await
            .map_err(io)
    }
    async fn begin_receiving_snapshot(&mut self) -> R<Box<Cursor<Vec<u8>>>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }
    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, super::Peer>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> R<()> {
        let cluster = self.cluster_id().await;
        let namespace = self.namespace.clone();
        let source = self.source.clone();
        let metadata = meta.clone();
        // Keep CPU-heavy decoding and signature replay off the async executor.
        // The blocking work cannot mutate the store if installation is cancelled.
        let machine = tokio::task::spawn_blocking(move || {
            Machine::<D>::decode_snapshot(
                snapshot.get_ref(),
                &metadata,
                &cluster,
                &namespace,
                source.as_ref(),
            )
        })
        .await
        .map_err(io)?
        .map_err(io)?;
        let mut d = self.inner.lock().await;
        machine.check_extension(&d.machine).map_err(io)?;
        d.checkpoint(&self.path, meta.clone(), Some(machine))
            .map_err(io)?;
        self.notify(&d.machine).map_err(io)
    }
    async fn get_current_snapshot(&mut self) -> R<Option<Snapshot<TypeConfig>>> {
        let d = self.inner.lock().await;
        let Some((meta, _)) = &d.image.snapshot else {
            return Ok(None);
        };
        let machine: Machine<D> = d.image.load_machine(&self.path).map_err(io)?;
        let data = serde_json::to_vec(&machine).map_err(io)?;
        Ok(Some(Snapshot {
            meta: meta.clone(),
            snapshot: Box::new(Cursor::new(data)),
        }))
    }
    async fn get_snapshot_builder(&mut self) -> Self {
        self.clone()
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use crate::{
        Identity, Result,
        consensus::Replicated,
        journal::{Command, SignedCommand, TrustHistory, TrustedCommand},
    };
    use identity::trust::{GenesisBuilder, sign_with_namespace};
    use protocol::{Namespace, TrustAction, TrustBusinessBinding};
    use state::{EmptyDomain, governance::Action};

    #[test]
    fn signed_snapshot_replay_checks_metadata_history_and_local_prefix() -> Result<()> {
        let key = Identity::generate();
        let actor = key.peer_id().to_string();
        let namespace = Namespace::builtin();
        let (genesis, pin) = GenesisBuilder::new(namespace.clone(), 1)
            .founder(key.peer_id(), "lab", key.public_key())
            .build()?;
        let mut trust = TrustState::new(&genesis, &pin)?;
        let mut records = Vec::new();
        for action in [
            TrustAction::RegisterService {
                service: "audit".into(),
                audience: actor.clone(),
                club: "lab".into(),
            },
            TrustAction::GrantPermission {
                id: "owner".into(),
                member: actor.clone(),
                service: "audit".into(),
                permission: "admin".into(),
            },
        ] {
            let mut record = trust.draft(action);
            sign_with_namespace(&mut record, &key, &namespace)?;
            trust.apply(&record)?;
            records.push(record);
        }
        let baseline = State::<EmptyDomain>::new(TrustBusinessBinding {
            genesis: pin,
            namespace: "governance".into(),
            audience: actor,
            service: "audit".into(),
            club: "lab".into(),
        })?;
        let cluster = state_hash(&baseline)?;
        let append = |machine: &mut Machine<EmptyDomain>, digest: &str| -> Result<()> {
            let revision = machine.state.revision;
            let command = SignedCommand::sign_with_namespace(
                &key,
                TrustedCommand {
                    genesis: cluster.clone(),
                    previous: state_hash(&machine.state)?,
                    identity: trust.checkpoint().clone(),
                    command: Command {
                        revision,
                        expires_ms: revision + 1000,
                        action: Action::<EmptyDomain>::AnchorDigest {
                            id: format!("record-{revision}"),
                            digest: protocol::digest(digest.as_bytes()),
                        },
                    },
                },
                &namespace,
            )?;
            let entry = Replicated {
                cluster: cluster.clone(),
                command,
                time_ms: revision + 1,
                identity: TrustHistory {
                    genesis: genesis.clone(),
                    records: if revision == 0 {
                        records.clone()
                    } else {
                        vec![]
                    },
                },
            };
            machine.apply_request(&entry, &cluster, &namespace, None)?;
            machine.applied = Some(LogId::new(
                openraft::CommittedLeaderId::new(1, 1),
                revision + 1,
            ));
            Ok(())
        };
        let mut prefix = Machine::initial(baseline);
        append(&mut prefix, "first")?;
        let mut leader = prefix.clone();
        for _ in 1..256 {
            append(&mut leader, "accepted")?;
        }
        let mut meta = SnapshotMeta {
            last_log_id: leader.applied,
            ..Default::default()
        };
        let bytes = serde_json::to_vec(&leader).map_err(crate::Error::protocol)?;
        let decode = |data: &[u8], meta: &SnapshotMeta<_, _>| {
            Machine::<EmptyDomain>::decode_snapshot(data, meta, &cluster, &namespace, None)
        };
        let start = std::time::Instant::now();
        let restored = decode(&bytes, &meta)?;
        println!(
            "snapshot_bytes={} replay_ms={}",
            bytes.len(),
            start.elapsed().as_millis()
        );
        assert_eq!(restored.state, leader.state);
        restored.check_extension(&prefix)?;
        assert!(prefix.check_extension(&restored).is_err());
        // A valid concurrent local write must survive an incompatible incoming snapshot.
        append(&mut prefix, "different")?;
        assert!(restored.check_extension(&prefix).is_err());
        meta.last_log_id = prefix.applied;
        assert!(decode(&bytes, &meta).is_err());
        meta.last_log_id = leader.applied;
        leader.audit.records[0].command.signature[0] ^= 1;
        let corrupt = serde_json::to_vec(&leader).map_err(crate::Error::protocol)?;
        assert!(decode(&corrupt, &meta).is_err());
        Ok(())
    }
}
