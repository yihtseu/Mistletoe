use agentic::{
    Error, Result, SERVICE, artifact,
    bridge::Bridge,
    config::{self, BridgeConfig, Manifest},
    domains::DomainsAction,
    server::Runtime,
};
use clap::{Parser, Subcommand};
use federation::{GenesisBuilder, Identity, Namespace, RecordBuilder};
use protocol::{
    TrustAction,
    research::{ArtifactId, ArtifactKind, VerificationReceipt, VerifierId, VerifyRequest},
};
use serde_json::json;
use std::path::PathBuf;
use verifier::{LeanEngine, Toolchain};

#[derive(Parser)]
#[command(about = "Permissioned agentic MCP node and local signing bridge")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Keygen {
        #[arg(long)]
        output: PathBuf,
    },
    Genesis {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        organization: String,
        #[arg(long)]
        group: String,
        #[arg(long)]
        voters: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Enroll {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        owner_key: PathBuf,
        #[arg(long)]
        member_key: PathBuf,
        #[arg(long, default_value = "write")]
        permission: String,
    },
    Serve {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        initialize: bool,
    },
    Bridge {
        #[arg(long)]
        config: PathBuf,
    },
    Apply {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        action: PathBuf,
    },
    Call {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        tool: String,
        #[arg(long)]
        arguments: PathBuf,
    },
    Draft {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        action: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Cosign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Artifact {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        dependency: Vec<String>,
        #[arg(long)]
        author_commitment: Option<String>,
    },
    Verify {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        verifier: String,
        #[arg(long)]
        lean: Option<PathBuf>,
        #[arg(long)]
        submit: bool,
    },
    Claim {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        artifact: String,
        #[arg(long)]
        nonce: String,
    },
}
fn append(
    manifest: &mut Manifest,
    owner: &Identity,
    cosigner: Option<&Identity>,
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
    if let Some(key) = cosigner {
        draft.sign(key)?;
    }
    manifest.records.push(draft.finish()?);
    Ok(())
}
#[tokio::main]
async fn main() {
    if let Err(error) = run(Cli::parse()).await {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Keygen { output } => {
            let key = Identity::generate();
            key.save_new(&output)?;
            println!(
                "{}",
                json!({"peer":key.peer_id().to_string(),"public_key":multibase::Base::Base64Pad.encode(key.public_key().encode_protobuf())})
            );
        }
        Command::Genesis {
            key,
            organization,
            group,
            voters,
            output,
        } => {
            let owner = Identity::load(&key)?;
            let (genesis, genesis_pin) = GenesisBuilder::new(Namespace::new(&organization, 1)?, 1)
                .founder(owner.peer_id(), &group, owner.public_key())
                .build()?;
            let mut manifest = Manifest {
                genesis,
                genesis_pin,
                audience: owner.peer_id().to_string(),
                group: group.clone(),
                voters: config::read_json(&voters)?,
                records: Vec::new(),
            };
            append(
                &mut manifest,
                &owner,
                None,
                TrustAction::RegisterService {
                    service: SERVICE.into(),
                    audience: owner.peer_id().to_string(),
                    club: group,
                },
            )?;
            append(
                &mut manifest,
                &owner,
                None,
                TrustAction::GrantPermission {
                    id: "founder-admin".into(),
                    member: owner.peer_id().to_string(),
                    service: SERVICE.into(),
                    permission: "admin".into(),
                },
            )?;
            manifest.trust()?;
            config::atomic_json(&output, &manifest)?;
        }
        Command::Enroll {
            manifest,
            owner_key,
            member_key,
            permission,
        } => {
            if !["read", "write", "admin"].contains(&permission.as_str()) {
                return Err(Error::Denied);
            }
            let mut root: Manifest = config::read_json(&manifest)?;
            let owner = Identity::load(&owner_key)?;
            let member = Identity::load(&member_key)?;
            let peer = member.peer_id().to_string();
            let group = root.group.clone();
            append(
                &mut root,
                &owner,
                Some(&member),
                TrustAction::ConfirmMember {
                    member: peer.clone(),
                    club: group,
                    device: Some(peer.clone()),
                    evidence: "manual".into(),
                    verifier: None,
                },
            )?;
            append(
                &mut root,
                &owner,
                None,
                TrustAction::GrantPermission {
                    id: format!("{peer}-{permission}"),
                    member: peer,
                    service: SERVICE.into(),
                    permission,
                },
            )?;
            config::atomic_json(&manifest, &root)?;
        }
        Command::Serve { config, initialize } => {
            let config = config::read_json::<config::NodeConfig>(&config)?;
            let listener = tokio::net::TcpListener::bind(config.listen).await?;
            let runtime = Runtime::start(config).await?;
            if initialize {
                runtime
                    .federation
                    .cluster()
                    .ok_or(Error::Denied)?
                    .initialize()
                    .await?;
            }
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            let served = axum::serve(listener, runtime.router())
                .with_graceful_shutdown(async move {
                    tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
                })
                .await;
            let drained = runtime.drain().await;
            let joined = runtime.join().await;
            served?;
            drained?;
            joined?;
        }
        Command::Bridge { config } => Bridge::new(config::read_json(&config)?)?.stdio().await?,
        Command::Apply { config, action } => println!(
            "{}",
            Bridge::new(config::read_json(&config)?)?
                .apply(config::read_json::<DomainsAction>(&action)?)
                .await?
        ),
        Command::Call {
            config,
            tool,
            arguments,
        } => println!(
            "{}",
            Bridge::new(config::read_json(&config)?)?
                .call(&tool, config::read_json(&arguments)?)
                .await?
        ),
        Command::Draft {
            config,
            action,
            output,
        } => {
            let config: BridgeConfig = config::read_json(&config)?;
            let bridge = Bridge::new(config.clone())?;
            let (_, history) = bridge.snapshot().await?;
            let trust = config.manifest.verify_history(&history)?;
            let mut draft = RecordBuilder::new(&trust, config::read_json(&action)?);
            draft.sign(&Identity::load(&config.key_file)?)?;
            config::atomic_json(&output, draft.record())?;
        }
        Command::Cosign {
            key,
            manifest,
            input,
            output,
        } => {
            let root: Manifest = config::read_json(&manifest)?;
            root.trust()?;
            let mut record = config::read_json(&input)?;
            identity::trust::sign_with_namespace(
                &mut record,
                &Identity::load(&key)?,
                &root.genesis.namespace,
            )?;
            config::atomic_json(&output, &record)?;
        }
        Command::Artifact {
            config,
            bundle,
            id,
            kind,
            dependency,
            author_commitment,
        } => {
            let config: BridgeConfig = config::read_json(&config)?;
            let kind = match kind.as_str() {
                "formal_spec" => ArtifactKind::FormalSpec,
                "proof_module" => ArtifactKind::ProofModule,
                "code_module" => ArtifactKind::CodeModule,
                "dataset" => ArtifactKind::Dataset,
                "experiment" => ArtifactKind::Experiment,
                _ => {
                    return Err(Error::protocol(
                        "kind must be formal_spec, proof_module, code_module, dataset, or experiment",
                    ));
                }
            };
            let content_digest = artifact::bundle_digest(&bundle)?;
            let author_commitment = match author_commitment {
                Some(commitment) => commitment,
                None => {
                    let signer = Identity::load(&config.key_file)?.peer_id().to_string();
                    artifact::author_commitment(&signer, &id, &content_digest)
                }
            };
            let research = protocol::research::ResearchArtifact {
                artifact_id: ArtifactId(id),
                content_digest,
                kind,
                dependencies: dependency.into_iter().map(ArtifactId).collect(),
                author_commitment,
            };
            research.validate()?;
            let result = Bridge::new(config)?
                .apply(DomainsAction::Research(state::research::Action::Register {
                    artifact: research.clone(),
                }))
                .await?;
            println!("{}", json!({"artifact": research, "result": result}));
        }
        Command::Verify {
            config,
            request,
            verifier,
            lean,
            submit,
        } => {
            let config: BridgeConfig = config::read_json(&config)?;
            let request: VerifyRequest = config::read_json(&request)?;
            let toolchain = match lean {
                Some(path) => Toolchain::detect_at(path)?,
                None => Toolchain::detect()?,
            };
            let engine = LeanEngine::new(toolchain, VerifierId(verifier));
            let outcome = engine.verify(&request)?;
            outcome.validate()?;
            let mut body = json!({"outcome": outcome});
            if submit {
                // The signed journal command binds this receipt to the local
                // signing identity; the peer id records who executed the run.
                let signer = Identity::load(&config.key_file)?.peer_id().to_string();
                let receipt = VerificationReceipt {
                    artifact_id: outcome.artifact_id.clone(),
                    verifier_profile: outcome.verifier_profile.clone(),
                    status: outcome.status,
                    evidence_digest: outcome.evidence_digest.clone(),
                    executor_signature: signer,
                };
                receipt.validate()?;
                let result = Bridge::new(config)?
                    .apply(DomainsAction::Research(
                        state::research::Action::RecordReceipt {
                            receipt: receipt.clone(),
                        },
                    ))
                    .await?;
                body["receipt"] = json!(receipt);
                body["result"] = result;
            }
            println!("{body}");
        }
        Command::Claim {
            config,
            artifact,
            nonce,
        } => {
            let result = Bridge::new(config::read_json(&config)?)?
                .apply(DomainsAction::Research(
                    state::research::Action::ClaimAuthorship {
                        artifact: ArtifactId(artifact.clone()),
                        nonce,
                    },
                ))
                .await?;
            println!("{}", json!({"artifact": artifact, "result": result}));
        }
    }
    Ok(())
}
