//! Live signed research receipts, capability accounting, and governance resolution.
mod support;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use agentic::{
    Error, Result, SERVICE,
    bridge::Bridge,
    config::{self, Manifest, NodeConfig},
    domains::DomainsAction,
    verification::{Job, verify_export},
};
use federation::{GenesisBuilder, Identity, Namespace};
use protocol::{
    TrustAction,
    agentic::*,
    research::{
        ArtifactId, ArtifactKind, ResearchArtifact, ResourceUsage, SoundnessPolicy,
        VerificationReceipt, VerificationStatus, VerifierId, VerifierProfile, VerifyOutcome,
        VerifyRequest, attribution, merkle,
    },
};
use state::research::{self, ArtifactRecord, Consensus};
use support::{Host, append, bridge, snapshot};

const SPEC_MAIN: &str = "def spec : Prop := True\n";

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
        join_voter: None,
        resources: Default::default(),
        manifest: manifest.clone(),
        key_file: keys.operator.clone(),
        data_dir: directory.path().join("data"),
        listen,
        p2p_listen,
        p2p: Default::default(),
        upstreams: BTreeMap::new(),
        identity_lease_ms: config::default_identity_lease_ms(),
        identity_quorum_renewal: false,
        replay_member_capacity: config::default_replay_member_capacity(),
    })
    .await?;
    host.runtime
        .federation
        .cluster()
        .ok_or(Error::Denied)?
        .initialize()
        .await?;
    let fixture = Fixture {
        host,
        manifest,
        keys,
    };
    let admin = fixture.client(Member::Operator)?;
    let author = fixture.client(Member::Author)?;
    let registrar = research::Action::SetResearchVerifier {
        profile: profile(fixture.peer(Member::VerifierA)),
        enabled: true,
    };
    assert!(
        admin_apply_research(&author, registrar.clone())
            .await
            .is_err()
    );
    admin_apply_research(&admin, registrar).await?;
    for member in [Member::VerifierB, Member::Operator] {
        admin_apply_research(
            &admin,
            research::Action::SetResearchVerifier {
                profile: profile(fixture.peer(member)),
                enabled: true,
            },
        )
        .await?;
    }
    Ok((fixture, directory))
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
        author_commitment: attribution::commitment(
            author,
            "local-fixture-nonce",
            id,
            content_digest,
        ),
    }
}

fn profile(verifier: &str) -> VerifierProfile {
    VerifierProfile {
        organization: verifier.into(),
        check: protocol::research::CheckKind::FormalProof,
        verifier_id: VerifierId(verifier.into()),
        toolchain_name: "test-verifier".into(),
        toolchain_version: "fixture".into(),
        environment_digest: protocol::digest(b"fixture environment"),
    }
}

fn outcome(request: &VerifyRequest, verifier: &str, status: VerificationStatus) -> VerifyOutcome {
    VerifyOutcome {
        artifact_id: request.artifact_id.clone(),
        verifier_profile: profile(verifier),
        status,
        evidence_digest: protocol::digest(format!("{verifier}:{status:?}").as_bytes()),
        resource: ResourceUsage {
            elapsed_ms: 0,
            peak_memory_bytes: 0,
        },
        violations: Vec::new(),
    }
}

fn receipt_from(
    fixture: &Fixture,
    member: Member,
    request: &VerifyRequest,
    status: VerificationStatus,
) -> Result<VerificationReceipt> {
    let outcome = outcome(request, fixture.peer(member), status);
    let key = Identity::load(fixture.keys.key_file(member))?;
    job(request).sign(&fixture.manifest.binding(), &key, outcome)
}

fn job(request: &VerifyRequest) -> Job {
    Job {
        request: request.clone(),
        task: "verify".into(),
        result: request.content_digest.clone(),
    }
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
async fn signed_quorum_reaches_verified_consensus() -> Result<()> {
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

    let receipt_a = receipt_from(
        &fixture,
        Member::VerifierA,
        &request,
        VerificationStatus::Verified,
    )?;
    let receipt_b = receipt_from(
        &fixture,
        Member::VerifierB,
        &request,
        VerificationStatus::Verified,
    )?;
    let author_receipt = receipt_from(
        &fixture,
        Member::Author,
        &request,
        VerificationStatus::Verified,
    )?;
    admin_apply_research(
        &admin,
        research::Action::SetResearchVerifier {
            profile: profile(fixture.peer(Member::Author)),
            enabled: true,
        },
    )
    .await?;
    assert!(record_receipt(&author, &author_receipt).await.is_err());

    record_receipt(&verifier_a, &receipt_a).await?;
    assert_eq!(
        artifact_record(&admin, &request.artifact_id)
            .await?
            .consensus,
        Consensus::Unverified
    );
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

    // Save the checkpoint separately from the exported state and evidence.
    let (export, _) = admin.snapshot().await?;
    let pin = export.proof.ok_or(Error::Denied)?.state_hash;
    let exported = export.state.ok_or(Error::Denied)?;
    let contributions = admin.call("contributions", serde_json::json!({})).await?;
    assert_eq!(contributions["report"]["state_hash"], pin);
    let rows = &contributions["report"]["executors"];
    let a = &rows[fixture.peer(Member::VerifierA)];
    let b = &rows[fixture.peer(Member::VerifierB)];
    assert_eq!(a["succeeded_units"], "2");
    assert_eq!(a["verdicts"]["verified"], 1);
    assert_eq!(b["verdicts"]["verified"], 1);
    assert!(b["success_basis_points"].is_null());
    let mut bundle = admin.export_receipt_bundle(&request.artifact_id.0).await?;
    let blobs = [Member::VerifierA, Member::VerifierB].map(|member| {
        let blob = format!("{}:Verified", fixture.peer(member)).into_bytes();
        (protocol::digest(&blob), blob)
    });
    let blobs = BTreeMap::from(blobs);
    let evidence = |digest: &str| blobs.get(digest).cloned().ok_or(Error::NotFound);
    let mut check = job(&request);
    verify_export(&exported, &pin, &check, &bundle, evidence)?;
    assert!(verify_export(&exported, &pin, &check, &bundle, |_| Ok(b"edited".to_vec())).is_err());
    assert!(verify_export(&exported, "wrong", &check, &bundle, evidence).is_err());
    check.result.push('!');
    assert!(verify_export(&exported, &pin, &check, &bundle, evidence).is_err());
    bundle["record"]["receipts"] = serde_json::json!({});
    assert!(verify_export(&exported, &pin, &job(&request), &bundle, evidence).is_err());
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
async fn failed_consensus_requires_two_signed_receipts() -> Result<()> {
    let (fixture, _directory) = boot().await?;
    let admin = fixture.client(Member::Operator)?;
    let author = fixture.client(Member::Author)?;
    let verifier_a = fixture.client(Member::VerifierA)?;
    let verifier_b = fixture.client(Member::VerifierB)?;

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
    let receipt_a = receipt_from(
        &fixture,
        Member::VerifierA,
        &request,
        VerificationStatus::Failed,
    )?;
    let receipt_b = receipt_from(
        &fixture,
        Member::VerifierB,
        &request,
        VerificationStatus::Failed,
    )?;
    record_receipt(&verifier_a, &receipt_a).await?;
    assert_eq!(
        artifact_record(&admin, &request.artifact_id)
            .await?
            .consensus,
        Consensus::Unverified
    );
    record_receipt(&verifier_b, &receipt_b).await?;
    let record = artifact_record(&admin, &request.artifact_id).await?;
    assert_eq!(record.consensus, Consensus::Failed);
    assert_eq!(record.receipts.len(), 2);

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

    let receipt = receipt_from(
        &fixture,
        Member::VerifierA,
        &request,
        VerificationStatus::Verified,
    )?;
    record_receipt(&verifier_a, &receipt).await?;
    assert_eq!(
        artifact_record(&admin, &request.artifact_id)
            .await?
            .consensus,
        Consensus::Unverified
    );
    let disputed = receipt_from(
        &fixture,
        Member::VerifierB,
        &request,
        VerificationStatus::Failed,
    )?;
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
    let late = receipt_from(
        &fixture,
        Member::Operator,
        &request,
        VerificationStatus::Verified,
    )?;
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
