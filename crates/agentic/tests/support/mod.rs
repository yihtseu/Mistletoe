//! In-process voters behind real HTTP and libp2p listeners.
#![allow(dead_code)]
use agentic::{
    Domains, Error, Result, SERVICE,
    bridge::Bridge,
    config::{self, BridgeConfig, Manifest, NodeConfig, ToolExecution, Upstream},
    server::Runtime,
};
use federation::{GenesisBuilder, Identity, Namespace, RecordBuilder};
use protocol::{TrustAction, agentic::*};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::oneshot, task::JoinHandle};

static HTTP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn http_payload_bytes() -> u64 {
    HTTP.load(std::sync::atomic::Ordering::Relaxed)
}

async fn count_http(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::body::HttpBody;
    let len = request.body().size_hint().exact().unwrap_or_default();
    let response = next.run(request).await;
    HTTP.fetch_add(
        len + response.body().size_hint().exact().unwrap_or_default(),
        std::sync::atomic::Ordering::Relaxed,
    );
    response
}

pub struct Host {
    pub config: NodeConfig,
    pub runtime: Arc<Runtime>,
    stop: oneshot::Sender<()>,
    http: JoinHandle<std::io::Result<()>>,
}
impl Host {
    pub async fn start(config: NodeConfig) -> Result<Self> {
        let listener = tokio::net::TcpListener::bind(config.listen).await?;
        let runtime = Runtime::start(config.clone()).await?;
        let router = runtime
            .router()
            .layer(axum::middleware::from_fn(count_http));
        let (stop, stopped) = oneshot::channel();
        let http = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
        });
        Ok(Self {
            config,
            runtime,
            stop,
            http,
        })
    }
    pub async fn close(self) -> Result<NodeConfig> {
        let _ = self.stop.send(());
        self.http.await.map_err(Error::protocol)??;
        let drained = self.runtime.drain().await;
        let joined = self.runtime.join().await;
        drained?;
        joined?;
        Ok(self.config)
    }
}

pub fn append(
    manifest: &mut Manifest,
    owner: &Identity,
    member: Option<&Identity>,
    action: TrustAction,
) -> Result<()> {
    let mut trust = identity::trust::TrustState::new_with_namespace(
        &manifest.genesis,
        &manifest.genesis_pin,
        manifest.genesis.namespace.clone(),
    )?;
    for record in &manifest.records {
        trust.apply(record)?;
    }
    let mut draft = RecordBuilder::new(&trust, action);
    draft.sign(owner)?;
    if let Some(key) = member {
        draft.sign(key)?;
    }
    manifest.records.push(draft.finish()?);
    Ok(())
}

pub async fn snapshot(client: &Bridge) -> Result<state::State<Domains>> {
    let mut last_error = String::new();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match client.snapshot().await {
                Ok((response, _)) => return response.state.ok_or(Error::Denied),
                Err(error) => last_error = error.to_string(),
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .map_err(|error| {
        Error::protocol(format!(
            "snapshot {}: {error}: {last_error}",
            client.config.node_peer
        ))
    })?
}

/// Voters occupy the first keys, in order. The first voter is the only admin.
/// Every further key belongs to an enrolled member with write access.
pub struct Net {
    pub directory: tempfile::TempDir,
    pub manifest: Manifest,
    pub keys: Vec<Identity>,
    pub paths: Vec<PathBuf>,
    pub hosts: Vec<Option<Host>>,
}
impl Net {
    pub async fn start(
        organization: &str,
        voters: usize,
        members: usize,
        upstreams: BTreeMap<String, Upstream>,
    ) -> Result<Self> {
        let directory = tempfile::tempdir()?;
        let keys: Vec<_> = (0..voters + members)
            .map(|_| Identity::generate())
            .collect();
        let mut paths = Vec::new();
        for (index, key) in keys.iter().enumerate() {
            let path = directory.path().join(format!("{index}.key"));
            key.save_new(&path)?;
            paths.push(path);
        }
        let sockets = (0..voters * 2)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0"))
            .collect::<std::io::Result<Vec<_>>>()?;
        let addresses = sockets
            .iter()
            .map(std::net::TcpListener::local_addr)
            .collect::<std::io::Result<Vec<_>>>()?;
        drop(sockets);
        let (p2p, http) = addresses.split_at(voters);
        let (genesis, genesis_pin) = GenesisBuilder::new(Namespace::new(organization, 1)?, 1)
            .founder(keys[0].peer_id(), "operators", keys[0].public_key())
            .build()?;
        let audience = keys[0].peer_id().to_string();
        let mut manifest = Manifest {
            genesis,
            genesis_pin,
            audience: audience.clone(),
            group: "operators".into(),
            voters: p2p
                .iter()
                .zip(&keys)
                .map(|(address, key)| {
                    format!(
                        "/ip4/127.0.0.1/tcp/{}/p2p/{}",
                        address.port(),
                        key.peer_id()
                    )
                })
                .collect(),
            records: Vec::new(),
        };
        append(
            &mut manifest,
            &keys[0],
            None,
            TrustAction::RegisterService {
                service: SERVICE.into(),
                audience,
                club: "operators".into(),
            },
        )?;
        for (index, key) in keys.iter().enumerate() {
            let member = key.peer_id().to_string();
            if index != 0 {
                append(
                    &mut manifest,
                    &keys[0],
                    Some(key),
                    TrustAction::ConfirmMember {
                        member: member.clone(),
                        club: "operators".into(),
                        device: Some(member.clone()),
                        evidence: "manual".into(),
                        verifier: None,
                    },
                )?;
            }
            append(
                &mut manifest,
                &keys[0],
                None,
                TrustAction::GrantPermission {
                    id: format!("access-{index}"),
                    member,
                    service: SERVICE.into(),
                    permission: if index == 0 { "admin" } else { "write" }.into(),
                },
            )?;
        }
        let mut hosts = Vec::new();
        for index in 0..voters {
            hosts.push(Some(
                Host::start(NodeConfig {
                    join_voter: None,
                    resources: Default::default(),
                    manifest: manifest.clone(),
                    key_file: paths[index].clone(),
                    data_dir: directory.path().join(format!("data-{index}")),
                    listen: http[index],
                    p2p_listen: vec![format!("/ip4/127.0.0.1/tcp/{}", p2p[index].port())],
                    p2p: Default::default(),
                    upstreams: upstreams.clone(),
                    identity_lease_ms: config::default_identity_lease_ms(),
                    identity_quorum_renewal: false,
                    replay_member_capacity: identity::mcp_envelope::REPLAY_CAPACITY,
                })
                .await?,
            ));
        }
        let net = Self {
            directory,
            manifest,
            keys,
            paths,
            hosts,
        };
        net.host(0)?
            .runtime
            .federation
            .cluster()
            .ok_or(Error::Denied)?
            .initialize()
            .await?;
        for index in 0..voters {
            snapshot(&net.client(index, index)?).await?;
        }
        Ok(net)
    }
    pub fn host(&self, index: usize) -> Result<&Host> {
        self.hosts[index].as_ref().ok_or(Error::Stopped)
    }
    pub fn peer(&self, index: usize) -> String {
        self.keys[index].peer_id().to_string()
    }
    /// A bridge signing with `key` against voter `host`.
    pub fn client(&self, key: usize, host: usize) -> Result<Bridge> {
        bridge(
            &self.manifest,
            &self.paths[key],
            self.host(host)?,
            &self.peer(host),
        )
    }
    pub async fn stop(&mut self, index: usize) -> Result<NodeConfig> {
        self.hosts[index]
            .take()
            .ok_or(Error::Stopped)?
            .close()
            .await
    }
    pub async fn resume(&mut self, index: usize, config: NodeConfig) -> Result<()> {
        self.hosts[index] = Some(Host::start(config).await?);
        Ok(())
    }
    pub async fn close(self) -> Result<()> {
        for host in self.hosts.into_iter().flatten() {
            host.close().await?;
        }
        Ok(())
    }
}

pub fn bridge(manifest: &Manifest, key: &Path, host: &Host, node_peer: &str) -> Result<Bridge> {
    Bridge::new(BridgeConfig {
        manifest: manifest.clone(),
        key_file: key.into(),
        endpoint: format!("http://{}/mcp", host.config.listen),
        node_peer: node_peer.into(),
        pinned_voters: None,
    })
}

pub fn upstream(url: String, tools: &[&str]) -> Upstream {
    Upstream {
        url,
        tools: tools
            .iter()
            .map(|name| ((*name).into(), ToolExecution::default()))
            .collect(),
        bearer_file: None,
    }
}

pub fn tool(id: &str, service: &str, executors: BTreeSet<String>, owner: &str) -> Tool {
    Tool {
        id: ToolId(id.into()),
        service: service.into(),
        name: id.into(),
        description: format!("Test tool {id}"),
        input_schema: json!({"type":"object"}),
        executors,
        allowed_owners: BTreeSet::from([owner.into()]),
        units: 1,
        requires_approval: false,
        enabled: true,
    }
}

pub fn grant(id: &str, agent: &str, tool: &str, calls: u64) -> Grant {
    Grant {
        id: CapabilityId(id.into()),
        agent: agent.into(),
        tools: BTreeSet::from([ToolId(tool.into())]),
        fixed_arguments: BTreeMap::new(),
        max_calls: calls,
        max_units: calls,
        ttl_ms: 3_600_000,
    }
}

pub fn submit(key: &str, capability: &str, tool: &str) -> Action {
    Action::Submit {
        key: key.into(),
        capability: CapabilityId(capability.into()),
        tool: ToolId(tool.into()),
        arguments_json: "{}".into(),
        ttl_ms: 600_000,
    }
}
