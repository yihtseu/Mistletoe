use crate::{Domains, Error, MAX_WIRE_BYTES, Result, SERVICE};
use federation::{Config, ConsensusConfig, Storage};
use identity::{Identity, trust::TrustState};
use journal::journal::TrustHistory;
use protocol::{TrustBusinessBinding, TrustGenesis, TrustRecord};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub genesis: TrustGenesis,
    pub genesis_pin: String,
    pub audience: String,
    pub group: String,
    pub voters: Vec<String>,
    pub records: Vec<TrustRecord>,
}
impl Manifest {
    pub fn trust(&self) -> Result<TrustState> {
        let mut trust = TrustState::new_with_namespace(
            &self.genesis,
            &self.genesis_pin,
            self.genesis.namespace.clone(),
        )?;
        for record in &self.records {
            trust.apply(record)?;
        }
        self.consensus().peers()?;
        if !trust.permits(&self.audience, &self.audience, SERVICE, "admin") {
            return Err(Error::Denied);
        }
        Ok(trust)
    }
    pub fn consensus(&self) -> ConsensusConfig {
        ConsensusConfig {
            members: self.voters.clone(),
        }
    }
    pub fn binding(&self) -> TrustBusinessBinding {
        TrustBusinessBinding {
            genesis: self.genesis_pin.clone(),
            namespace: "governance".into(),
            audience: self.audience.clone(),
            service: SERVICE.into(),
            club: self.group.clone(),
        }
    }
    pub fn application_pin(&self) -> Result<String> {
        let state = federation::Cluster::<crate::Domains>::genesis(
            state::State::new(self.binding())?,
            &self.consensus().peers()?,
        )?;
        Ok(protocol::digest(
            &serde_json::to_vec(&state).map_err(Error::protocol)?,
        ))
    }
    pub fn verify_history(&self, history: &TrustHistory) -> Result<TrustState> {
        let mut trust = TrustState::new_with_namespace(
            &history.genesis,
            &self.genesis_pin,
            self.genesis.namespace.clone(),
        )?;
        for record in &history.records {
            trust.apply(record)?;
        }
        Ok(trust)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub url: String,
    pub tools: BTreeMap<String, ToolExecution>,
    pub bearer_file: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ToolExecution {
    pub timeout_ms: u64,
    pub lease_ms: u64,
}

impl Default for ToolExecution {
    fn default() -> Self {
        Self {
            timeout_ms: 30_000,
            lease_ms: 60_000,
        }
    }
}

impl ToolExecution {
    pub(crate) fn covers_request(self, remaining_ms: u64) -> bool {
        remaining_ms.saturating_sub(crate::EXECUTION_COMMIT_MARGIN_MS) > self.timeout_ms
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinVoter {
    pub id: u64,
    pub seeds: BTreeMap<u64, state::governance::ConsensusPeer>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    #[serde(default)]
    pub join_voter: Option<JoinVoter>,
    #[serde(default)]
    pub resources: crate::resources::Policy,
    pub manifest: Manifest,
    pub key_file: PathBuf,
    pub data_dir: PathBuf,
    pub listen: SocketAddr,
    pub p2p_listen: Vec<String>,
    #[serde(default)]
    pub p2p: federation::RoutingPolicy,
    pub upstreams: BTreeMap<String, Upstream>,
    #[serde(default = "default_identity_lease_ms")]
    pub identity_lease_ms: u64,
    #[serde(default)]
    pub identity_quorum_renewal: bool,
    #[serde(default = "default_replay_member_capacity")]
    pub replay_member_capacity: usize,
}
pub fn default_replay_member_capacity() -> usize {
    256
}
pub fn default_identity_lease_ms() -> u64 {
    federation::DEFAULT_MAX_STALENESS.as_secs() * 1000
}
pub(crate) fn validate_upstreams(upstreams: &BTreeMap<String, Upstream>) -> Result<()> {
    for upstream in upstreams.values() {
        endpoint(&upstream.url)?;
        if upstream.tools.is_empty() {
            return Err(Error::Denied);
        }
        for (name, tool) in &upstream.tools {
            if tool.timeout_ms == 0
                || tool.lease_ms > protocol::agentic::MAX_LEASE_MS
                || !tool.covers_request(tool.lease_ms)
            {
                return Err(Error::protocol(format!(
                    "invalid timeout or lease for tool {name}"
                )));
            }
        }
        if let Some(path) = &upstream.bearer_file {
            secret(path)?;
        }
    }
    Ok(())
}

impl NodeConfig {
    pub fn federation(&self, key: Identity) -> Result<Config<Domains>> {
        self.manifest.trust()?;
        if self.replay_member_capacity == 0
            || self.replay_member_capacity > identity::mcp_envelope::REPLAY_CAPACITY
        {
            return Err(Error::Denied);
        }
        if !self.listen.ip().is_loopback() || self.p2p_listen.is_empty() {
            return Err(Error::Denied);
        }
        validate_upstreams(&self.upstreams)?;
        let mut config = Config::new(
            key,
            self.manifest.genesis.clone(),
            Storage {
                trust: self.data_dir.join("identity.jsonl"),
                journal: self.data_dir.join("chain.json"),
            },
        )?;
        config.binding = self.manifest.binding();
        config.max_staleness = Duration::from_millis(self.identity_lease_ms);
        config.consensus = Some(self.manifest.consensus());
        config.network.routing = self.p2p.clone();
        config.network.listen = self
            .p2p_listen
            .iter()
            .map(|s| s.parse().map_err(Error::protocol))
            .collect::<Result<_>>()?;
        Ok(config)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeConfig {
    pub manifest: Manifest,
    pub key_file: PathBuf,
    pub endpoint: String,
    pub node_peer: String,
    /// A reviewed current roster replaces the initial endpoint allowlist only.
    /// Application and identity pins always derive from the original manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_voters: Option<BTreeMap<u64, state::governance::ConsensusPeer>>,
}

pub fn endpoint(value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value).map_err(Error::protocol)?;
    let local = url
        .host_str()
        .and_then(|s| s.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !(url.scheme() == "https" || (url.scheme() == "http" && local))
    {
        return Err(Error::Denied);
    }
    Ok(url)
}
pub fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(Error::protocol)
}
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take((MAX_WIRE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_WIRE_BYTES {
        return Err(Error::Capacity);
    }
    serde_json::from_slice(&bytes).map_err(Error::protocol)
}
pub fn secret(path: &Path) -> Result<String> {
    use std::os::unix::fs::PermissionsExt;
    if fs::metadata(path)?.permissions().mode() & 0o777 != 0o600 {
        return Err(Error::Denied);
    }
    let mut value = String::new();
    fs::File::open(path)?
        .take(8193)
        .read_to_string(&mut value)?;
    if value.len() > 8192 || value.trim().is_empty() {
        return Err(Error::Denied);
    }
    Ok(value.trim().into())
}
pub fn private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    if !path.is_dir() || fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
        return Err(Error::Denied);
    }
    Ok(())
}
pub fn atomic_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write_json(path, value, true)
}
/// Write a new private file without replacing an existing key or configuration.
pub fn create_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write_json(path, value, false)
}
fn write_json(path: &Path, value: &impl Serialize, replace: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(&mut file, value).map_err(Error::protocol)?;
    file.flush()?;
    file.as_file().sync_all()?;
    if replace {
        file.persist(path).map_err(Error::protocol)?;
    } else {
        file.persist_noclobber(path).map_err(Error::protocol)?;
    }
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}
