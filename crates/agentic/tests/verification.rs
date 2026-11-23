//! End-to-end multi-verifier verification workflow against a live in-process
//! node: artifact registration, agentic budget reservation, heterogeneous
//! Lean verification, multi-verifier receipt consensus, soundness rejection,
//! and governance adjudication of a disputed artifact.
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use agentic::{
    Domains, Error, Result, SERVICE,
    bridge::Bridge,
    config::{self, BridgeConfig, Manifest, NodeConfig},
    domains::DomainsAction,
    server::Runtime,
};
use federation::{GenesisBuilder, Identity, Namespace, RecordBuilder};
use protocol::{
    TrustAction,
    agentic::*,
    research::{
        ArtifactId, ArtifactKind, ResearchArtifact, SoundnessPolicy, SoundnessRule,
        VerificationReceipt, VerificationStatus, VerifierId, VerifierProfile, VerifyOutcome,
        VerifyRequest, merkle,
    },
};
use state::research::{self, ArtifactRecord, Consensus};
use tokio::{sync::oneshot, task::JoinHandle};
use verifier::{LeanEngine, Toolchain};

const SPEC_MAIN: &str = "def spec : Prop := True\n";

struct Host {
    config: NodeConfig,
    runtime: Arc<Runtime>,
    stop: oneshot::Sender<()>,
    http: JoinHandle<std::io::Result<()>>,
}
impl Host {
    async fn start(config: NodeConfig) -> Result<Self> {
        let listener = tokio::net::TcpListener::bind(config.listen).await?;
        let runtime = Runtime::start(config.clone()).await?;
        let router = runtime.router();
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
    async fn close(self) -> Result<NodeConfig> {
        let _ = self.stop.send(());
        self.http.await.map_err(Error::protocol)??;
        let drained = self.runtime.drain().await;
        let joined = self.runtime.join().await;
        drained?;
        joined?;
        Ok(self.config)
    }
}

fn append(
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

fn bridge(manifest: &Manifest, key_file: &Path, host: &Host, node_peer: &str) -> Result<Bridge> {
    Bridge::new(BridgeConfig {
        manifest: manifest.clone(),
        key_file: key_file.into(),
        endpoint: format!("http://{}/mcp", host.config.listen),
        node_peer: node_peer.into(),
    })
}

async fn snapshot(client: &Bridge) -> Result<state::State<Domains>> {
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

/// The four enrolled members of the verification fixture. The operator is the
/// node voter and the only admin; every member signs its own bridge requests.
#[derive(Clone, Copy)]
enum Member {
    Operator,
    Author,
    VerifierA,
    VerifierB,
}

struct MemberKeys {
    operator: PathBuf,
    author: PathBuf,
    verifier_a: PathBuf,
    verifier_b: PathBuf,
    operator_peer: String,
    author_peer: String,
    verifier_a_peer: String,
    verifier_b_peer: String,
}
impl MemberKeys {
    fn key_file(&self, member: Member) -> &Path {
        match member {
            Member::Operator => &self.operator,
            Member::Author => &self.author,
            Member::VerifierA => &self.verifier_a,
            Member::VerifierB => &self.verifier_b,
        }
    }
    fn peer(&self, member: Member) -> &str {
        match member {
            Member::Operator => &self.operator_peer,
            Member::Author => &self.author_peer,
            Member::VerifierA => &self.verifier_a_peer,
            Member::VerifierB => &self.verifier_b_peer,
        }
    }
}

struct Fixture {
    host: Host,
    manifest: Manifest,
    keys: MemberKeys,
}
impl Fixture {
    /// A locally signing bridge for `member`; the single voter node serves
    /// every member, and `node_peer` must be that voter's peer id.
    fn client(&self, member: Member) -> Result<Bridge> {
        bridge(
            &self.manifest,
            self.keys.key_file(member),
            &self.host,
            &self.keys.operator_peer,
        )
    }
    fn peer(&self, member: Member) -> &str {
        self.keys.peer(member)
    }
}

/// Boot one voter node with four enrolled members: the operator (admin), the
/// author, and two independent verifiers. Returns the fixture together with
/// the temporary directory that owns the node data and key files.
async fn boot() -> Result<(Fixture, tempfile::TempDir)> {
    let directory = tempfile::tempdir()?;
    let named = [
        ("operator", Identity::generate()),
        ("author", Identity::generate()),
        ("verifier-a", Identity::generate()),
        ("verifier-b", Identity::generate()),
    ];
    let mut key_files = BTreeMap::new();
    for (name, identity) in &named {
        let path = directory.path().join(format!("{name}.key"));
        identity.save_new(&path)?;
        key_files.insert(*name, path);
    }
    let peer = |name: &str| -> Result<String> {
        Ok(named
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .ok_or(Error::Denied)?
            .1
            .peer_id()
            .to_string())
    };
    let keys = MemberKeys {
        operator: key_files.remove("operator").ok_or(Error::Denied)?,
        author: key_files.remove("author").ok_or(Error::Denied)?,
        verifier_a: key_files.remove("verifier-a").ok_or(Error::Denied)?,
        verifier_b: key_files.remove("verifier-b").ok_or(Error::Denied)?,
        operator_peer: peer("operator")?,
        author_peer: peer("author")?,
        verifier_a_peer: peer("verifier-a")?,
        verifier_b_peer: peer("verifier-b")?,
    };
    let socket = std::net::TcpListener::bind("127.0.0.1:0")?;
    let voter = format!(
        "/ip4/127.0.0.1/tcp/{}/p2p/{}",
        socket.local_addr()?.port(),
        keys.operator_peer
    );
    drop(socket);
    let (genesis, genesis_pin) = GenesisBuilder::new(Namespace::new("agents", 1)?, 1)
        .founder(named[0].1.peer_id(), "operators", named[0].1.public_key())
        .build()?;
    let mut manifest = Manifest {
        genesis,
        genesis_pin,
        audience: keys.operator_peer.clone(),
        group: "operators".into(),
        voters: vec![voter],
        records: Vec::new(),
    };
    append(
        &mut manifest,
        &named[0].1,
        None,
        TrustAction::RegisterService {
            service: SERVICE.into(),
            audience: keys.operator_peer.clone(),
            club: "operators".into(),
        },
    )?;
    for (name, identity) in &named {
        if *name != "operator" {
            append(
                &mut manifest,
                &named[0].1,
                Some(identity),
                TrustAction::ConfirmMember {
                    member: identity.peer_id().to_string(),
                    club: "operators".into(),
                    device: Some(identity.peer_id().to_string()),
                    evidence: "manual".into(),
                    verifier: None,
                },
            )?;
        }
        append(
            &mut manifest,
            &named[0].1,
            None,
            TrustAction::GrantPermission {
                id: format!("access-{name}"),
                member: identity.peer_id().to_string(),
                service: SERVICE.into(),
                permission: if *name == "operator" {
                    "admin"
                } else {
                    "write"
                }
                .into(),
            },
        )?;
    }
    let socket = std::net::TcpListener::bind("127.0.0.1:0")?;
    let listen = socket.local_addr()?;
    drop(socket);
    let p2p_listen = vec![
        manifest.voters[0]
            .split("/p2p/")
            .next()
            .ok_or(Error::Denied)?
            .into(),
    ];
    let host = Host::start(NodeConfig {
        manifest: manifest.clone(),
        key_file: keys.operator.clone(),
        data_dir: directory.path().join("data"),
        listen,
        p2p_listen,
        upstreams: BTreeMap::new(),
        identity_lease_ms: config::default_identity_lease_ms(),
        replay_member_capacity: config::default_replay_member_capacity(),
    })
    .await?;
    host.runtime
        .federation
        .cluster()
        .ok_or(Error::Denied)?
        .initialize()
        .await?;
    Ok((
        Fixture {
            host,
            manifest,
            keys,
        },
        directory,
    ))
}

fn bundle(main: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("Main.lean".to_string(), main.to_string()),
        ("spec/Main.lean".to_string(), SPEC_MAIN.to_string()),
    ])
}

fn files(sources: &BTreeMap<String, String>) -> Vec<(&str, &[u8])> {
    sources
        .iter()
        .map(|(path, content)| (path.as_str(), content.as_bytes()))
        .collect()
}

fn digests(sources: &BTreeMap<String, String>) -> Result<(String, String)> {
    let content_digest = merkle::root(files(sources))
        .ok_or_else(|| Error::protocol("verification bundle must not be empty"))?;
    let specification_digest = merkle::prefixed_root("spec", files(sources))
        .ok_or_else(|| Error::protocol("verification bundle must carry a spec/ prefix"))?;
    Ok((content_digest, specification_digest))
}

fn policy() -> SoundnessPolicy {
    SoundnessPolicy {
        reject_unproven_stubs: true,
        reject_undeclared_axioms: true,
        reject_specification_drift: true,
        timeout_ms: 120_000,
        max_memory_bytes: 8 << 30,
    }
}

fn verify_request(artifact_id: &str, sources: &BTreeMap<String, String>) -> Result<VerifyRequest> {
    let (content_digest, specification_digest) = digests(sources)?;
    Ok(VerifyRequest {
        artifact_id: ArtifactId(artifact_id.into()),
        content_digest,
        specification_digest,
        sources: sources.clone(),
        policy: policy(),
    })
}

fn artifact(id: &str, content_digest: &str, author: &str) -> ResearchArtifact {
    ResearchArtifact {
        artifact_id: ArtifactId(id.into()),
        content_digest: content_digest.to_string(),
        kind: ArtifactKind::ProofModule,
        dependencies: Vec::new(),
        author_commitment: agentic::artifact::author_commitment(author, id, content_digest),
    }
}

/// Pin the second verifier environment to the elan-managed Lean 4.35.0 so the
/// two verifiers commit to genuinely heterogeneous toolchains.
fn legacy_toolchain() -> Result<Toolchain> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or(Error::Denied)?;
    let toolchains = home.join(".elan").join("toolchains");
    let mut legacy = None;
    for entry in std::fs::read_dir(&toolchains)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().contains("4.35.0") {
            let lean = entry.path().join("bin").join("lean");
            if lean.is_file() {
                legacy = Some(lean);
                break;
            }
        }
    }
    let lean =
        legacy.ok_or_else(|| Error::protocol("elan toolchain containing 4.35.0 not found"))?;
    let toolchain = Toolchain::detect_at(lean)?;
    if toolchain.version != "4.35.0" {
        return Err(Error::protocol(format!(
            "unexpected legacy toolchain version: {}",
            toolchain.version
        )));
    }
    Ok(toolchain)
}

fn run(engine: LeanEngine, request: VerifyRequest) -> JoinHandle<verifier::Result<VerifyOutcome>> {
    tokio::task::spawn_blocking(move || engine.verify(&request))
}

fn receipt_from(outcome: &VerifyOutcome) -> Result<VerificationReceipt> {
    let receipt = VerificationReceipt {
        artifact_id: outcome.artifact_id.clone(),
        verifier_profile: outcome.verifier_profile.clone(),
        status: outcome.status,
        evidence_digest: outcome.evidence_digest.clone(),
        executor_signature: format!("sig-{}", outcome.verifier_profile.verifier_id.0),
    };
    receipt.validate().map_err(Error::protocol)?;
    Ok(receipt)
}

async fn register_artifact(client: &Bridge, artifact: &ResearchArtifact) -> Result<()> {
    client
        .apply(DomainsAction::Research(research::Action::Register {
            artifact: artifact.clone(),
        }))
        .await
        .map(|_| ())
}

async fn record_receipt(client: &Bridge, receipt: &VerificationReceipt) -> Result<()> {
    client
        .apply(DomainsAction::Research(research::Action::RecordReceipt {
            receipt: receipt.clone(),
        }))
        .await
        .map(|_| ())
}

async fn artifact_record(client: &Bridge, id: &ArtifactId) -> Result<ArtifactRecord> {
    snapshot(client)
        .await?
        .domain
        .research
        .artifacts
        .get(id)
        .cloned()
        .ok_or(Error::Denied)
}

#[tokio::test]
async fn heterogeneous_verifiers_reach_verified_consensus() -> Result<()> {
    let (fixture, _directory) = boot().await?;
    let admin = fixture.client(Member::Operator)?;
    let author = fixture.client(Member::Author)?;
    let verifier_a = fixture.client(Member::VerifierA)?;
    let verifier_b = fixture.client(Member::VerifierB)?;

    // 1. The author registers the Lean bundle through the locally signed apply
    // flow; the record starts Unverified and duplicate ids are rejected.
    let sources = bundle("theorem t : True := trivial\n");
    let request = verify_request("artifact-multi-verifier", &sources)?;
    let registered = artifact(
        "artifact-multi-verifier",
        &request.content_digest,
        fixture.peer(Member::Author),
    );
    register_artifact(&author, &registered).await?;
    let record = artifact_record(&admin, &request.artifact_id).await?;
    assert_eq!(record.artifact, registered);
    assert_eq!(record.consensus, Consensus::Unverified);
    assert!(record.receipts.is_empty());
    assert!(register_artifact(&author, &registered).await.is_err());

    // 2. The admin scopes a verification tool and grants the author a budget;
    // submitting a task reserves units on the capability until the executor
    // completes the task.
    let tool = ToolId("lean-verify".into());
    admin
        .apply(Action::RegisterTool {
            tool: Tool {
                id: tool.clone(),
                service: "verification".into(),
                name: "lean".into(),
                description: "Scoped Lean verification".into(),
                input_schema: serde_json::json!({"type":"object"}),
                executors: BTreeSet::from([
                    fixture.peer(Member::VerifierA).to_string(),
                    fixture.peer(Member::VerifierB).to_string(),
                ]),
                allowed_owners: BTreeSet::from([fixture.peer(Member::Operator).to_string()]),
                units: 2,
                requires_approval: false,
                enabled: true,
            },
        })
        .await?;
    let capability = CapabilityId("verification-budget".into());
    admin
        .apply(Action::Grant {
            grant: Grant {
                id: capability.clone(),
                agent: fixture.peer(Member::Author).to_string(),
                tools: BTreeSet::from([tool.clone()]),
                fixed_arguments: BTreeMap::from([("scope".into(), serde_json::json!("verify"))]),
                max_calls: 4,
                max_units: 8,
                ttl_ms: 600_000,
            },
        })
        .await?;
    author
        .apply(Action::Submit {
            key: "verify".into(),
            capability: capability.clone(),
            tool: tool.clone(),
            arguments_json: serde_json::json!({"scope":"verify"}).to_string(),
            ttl_ms: 300_000,
        })
        .await?;
    let task = task_id(fixture.peer(Member::Author), "verify");
    let budgeted = snapshot(&admin).await?;
    let reserved = &budgeted.domain.agentic.capabilities[&capability];
    assert_eq!(reserved.reserved_calls, 1);
    assert_eq!(reserved.reserved_units, 2);
    assert_eq!(reserved.used_calls, 0);
    assert_eq!(reserved.used_units, 0);
    assert_eq!(budgeted.domain.agentic.tasks[&task].units, 2);
    assert!(matches!(
        budgeted.domain.agentic.tasks[&task].state,
        TaskState::Queued
    ));
    verifier_a
        .apply(Action::Claim {
            task: task.clone(),
            lease_ms: 60_000,
        })
        .await?;
    verifier_a
        .apply(Action::Start {
            task: task.clone(),
            attempt: 1,
        })
        .await?;
    verifier_a
        .apply(Action::Complete {
            task: task.clone(),
            attempt: 1,
            receipt: Receipt {
                output_json: serde_json::json!({"status":"verified"}).to_string(),
                is_error: false,
            },
        })
        .await?;
    let finished = snapshot(&admin).await?;
    assert!(matches!(
        finished.domain.agentic.tasks[&task].state,
        TaskState::Succeeded { .. }
    ));
    let spent = &finished.domain.agentic.capabilities[&capability];
    assert_eq!(spent.used_calls, 1);
    assert_eq!(spent.used_units, 2);
    assert_eq!(spent.reserved_calls, 0);
    assert_eq!(spent.reserved_units, 0);

    // 3. Two distinct members verify the same request with heterogeneous
    // toolchains; both reach Verified with different environment commitments.
    let engine_a = LeanEngine::new(
        Toolchain::detect()?,
        VerifierId(fixture.peer(Member::VerifierA).to_string()),
    );
    let engine_b = LeanEngine::new(
        legacy_toolchain()?,
        VerifierId(fixture.peer(Member::VerifierB).to_string()),
    );
    let run_a = run(engine_a, request.clone());
    let run_b = run(engine_b, request.clone());
    let outcome_a = run_a.await.map_err(Error::protocol)??;
    let outcome_b = run_b.await.map_err(Error::protocol)??;
    outcome_a.validate().map_err(Error::protocol)?;
    outcome_b.validate().map_err(Error::protocol)?;
    assert_eq!(outcome_a.status, VerificationStatus::Verified);
    assert_eq!(outcome_b.status, VerificationStatus::Verified);
    assert_eq!(
        outcome_a.verifier_profile.verifier_id.0,
        fixture.peer(Member::VerifierA)
    );
    assert_eq!(
        outcome_b.verifier_profile.verifier_id.0,
        fixture.peer(Member::VerifierB)
    );
    assert_ne!(
        outcome_a.verifier_profile.toolchain_version,
        outcome_b.verifier_profile.toolchain_version
    );
    assert_ne!(
        outcome_a.verifier_profile.environment_digest,
        outcome_b.verifier_profile.environment_digest
    );

    // 4. Each verifier files its own receipt, matching its member id, and the
    // replicated consensus turns Verified; a duplicate receipt is rejected.
    let receipt_a = receipt_from(&outcome_a)?;
    let receipt_b = receipt_from(&outcome_b)?;
    record_receipt(&verifier_a, &receipt_a).await?;
    record_receipt(&verifier_b, &receipt_b).await?;
    let verified = artifact_record(&admin, &request.artifact_id).await?;
    assert_eq!(verified.consensus, Consensus::Verified);
    assert_eq!(verified.receipts.len(), 2);
    assert_eq!(
        verified.receipts[&VerifierId(fixture.peer(Member::VerifierA).to_string())],
        receipt_a
    );
    assert_eq!(
        verified.receipts[&VerifierId(fixture.peer(Member::VerifierB).to_string())],
        receipt_b
    );
    assert!(verified.resolution.is_none());
    let duplicate = match record_receipt(&verifier_a, &receipt_a).await {
        Ok(_) => return Err(Error::Denied),
        Err(error) => error,
    };
    assert!(
        duplicate
            .to_string()
            .contains("conflicts with current state"),
        "{duplicate}"
    );

    fixture.host.close().await?;
    Ok(())
}

#[tokio::test]
async fn unproven_stub_fails_soundness_and_turns_consensus_failed() -> Result<()> {
    let (fixture, _directory) = boot().await?;
    let admin = fixture.client(Member::Operator)?;
    let author = fixture.client(Member::Author)?;
    let verifier_a = fixture.client(Member::VerifierA)?;

    // An artifact whose proof is `sorry` violates the unproven-stub rule; the
    // engine reports Failed and one Failed receipt settles the consensus.
    let sources = bundle("theorem u : False := by sorry\n");
    let request = verify_request("artifact-sorry-stub", &sources)?;
    register_artifact(
        &author,
        &artifact(
            "artifact-sorry-stub",
            &request.content_digest,
            fixture.peer(Member::Author),
        ),
    )
    .await?;
    let engine = LeanEngine::new(
        Toolchain::detect()?,
        VerifierId(fixture.peer(Member::VerifierA).to_string()),
    );
    let outcome = run(engine, request.clone())
        .await
        .map_err(Error::protocol)??;
    outcome.validate().map_err(Error::protocol)?;
    assert_eq!(outcome.status, VerificationStatus::Failed);
    assert!(
        outcome
            .violations
            .iter()
            .any(|violation| violation.rule == SoundnessRule::UnprovenStub)
    );
    let receipt = receipt_from(&outcome)?;
    record_receipt(&verifier_a, &receipt).await?;
    let record = artifact_record(&admin, &request.artifact_id).await?;
    assert_eq!(record.consensus, Consensus::Failed);
    assert_eq!(record.receipts.len(), 1);

    fixture.host.close().await?;
    Ok(())
}

#[tokio::test]
async fn verifier_disagreement_turns_uncertain_until_admin_resolution() -> Result<()> {
    let (fixture, _directory) = boot().await?;
    let admin = fixture.client(Member::Operator)?;
    let author = fixture.client(Member::Author)?;
    let verifier_a = fixture.client(Member::VerifierA)?;
    let verifier_b = fixture.client(Member::VerifierB)?;

    let sources = bundle("theorem v : True := trivial\n");
    let request = verify_request("artifact-disputed", &sources)?;
    register_artifact(
        &author,
        &artifact(
            "artifact-disputed",
            &request.content_digest,
            fixture.peer(Member::Author),
        ),
    )
    .await?;

    // Verifier-a's engine run reports Verified; verifier-b's environment
    // reports Failed with its own evidence, turning the consensus Uncertain.
    let engine_a = LeanEngine::new(
        Toolchain::detect()?,
        VerifierId(fixture.peer(Member::VerifierA).to_string()),
    );
    let outcome_a = run(engine_a, request.clone())
        .await
        .map_err(Error::protocol)??;
    assert_eq!(outcome_a.status, VerificationStatus::Verified);
    record_receipt(&verifier_a, &receipt_from(&outcome_a)?).await?;
    assert_eq!(
        artifact_record(&admin, &request.artifact_id)
            .await?
            .consensus,
        Consensus::Verified
    );
    let disputed = VerificationReceipt {
        artifact_id: request.artifact_id.clone(),
        verifier_profile: VerifierProfile {
            verifier_id: VerifierId(fixture.peer(Member::VerifierB).to_string()),
            toolchain_name: "lean".into(),
            toolchain_version: "4.35.0".into(),
            environment_digest: protocol::digest(b"verifier-b sandbox environment"),
        },
        status: VerificationStatus::Failed,
        evidence_digest: protocol::digest(b"verifier-b evidence: type mismatch in Main.lean"),
        executor_signature: "sig-verifier-b-sandbox".into(),
    };
    disputed.validate().map_err(Error::protocol)?;
    record_receipt(&verifier_b, &disputed).await?;
    let contested = artifact_record(&admin, &request.artifact_id).await?;
    assert_eq!(contested.consensus, Consensus::Uncertain);
    assert_eq!(contested.receipts.len(), 2);

    // Only an admin resolves an Uncertain consensus; the signed note is
    // recorded as the terminal adjudication.
    let forbidden = admin_apply_research(
        &author,
        research::Action::Resolve {
            artifact: request.artifact_id.clone(),
            status: VerificationStatus::Verified,
            note: "author attempt".into(),
        },
    )
    .await;
    assert!(forbidden.is_err());
    admin_apply_research(
        &admin,
        research::Action::Resolve {
            artifact: request.artifact_id.clone(),
            status: VerificationStatus::Verified,
            note: "adjudication board reproduced verifier-a's result on a third toolchain".into(),
        },
    )
    .await?;
    let resolved = artifact_record(&admin, &request.artifact_id).await?;
    assert_eq!(resolved.consensus, Consensus::Verified);
    let adjudication = resolved.resolution.clone().ok_or(Error::Denied)?;
    assert_eq!(adjudication.author, fixture.peer(Member::Operator));
    assert!(!adjudication.note.is_empty());

    // The sealed record rejects further receipts and re-resolution.
    let late = VerificationReceipt {
        artifact_id: request.artifact_id.clone(),
        verifier_profile: VerifierProfile {
            verifier_id: VerifierId(fixture.peer(Member::Operator).to_string()),
            toolchain_name: "lean".into(),
            toolchain_version: "4.36.0".into(),
            environment_digest: protocol::digest(b"operator review environment"),
        },
        status: VerificationStatus::Verified,
        evidence_digest: protocol::digest(b"operator review evidence"),
        executor_signature: "sig-operator-review".into(),
    };
    late.validate().map_err(Error::protocol)?;
    let sealed = match record_receipt(&admin, &late).await {
        Ok(_) => return Err(Error::Denied),
        Err(error) => error,
    };
    assert!(
        sealed.to_string().contains("conflicts with current state"),
        "{sealed}"
    );
    let re_resolve = match admin_apply_research(
        &admin,
        research::Action::Resolve {
            artifact: request.artifact_id.clone(),
            status: VerificationStatus::Failed,
            note: "second thoughts".into(),
        },
    )
    .await
    {
        Ok(_) => return Err(Error::Denied),
        Err(error) => error,
    };
    assert!(
        re_resolve
            .to_string()
            .contains("conflicts with current state"),
        "{re_resolve}"
    );

    fixture.host.close().await?;
    Ok(())
}

async fn admin_apply_research(client: &Bridge, action: research::Action) -> Result<()> {
    client
        .apply(DomainsAction::Research(action))
        .await
        .map(|_| ())
}
