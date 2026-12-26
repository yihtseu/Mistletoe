mod enrollment;

use agentic::{
    Error, Result, SERVICE,
    bridge::{Bridge, ClaimAuthorshipInput, RegisterArtifactInput},
    config::{self, BridgeConfig, Manifest},
    domains::DomainsAction,
    server::Runtime,
};
use clap::{Parser, Subcommand};
use federation::{GenesisBuilder, Identity, Namespace, RecordBuilder};
use protocol::TrustAction;
use serde_json::json;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "mistletoe",
    about = "Permissioned agentic MCP node and local signing bridge"
)]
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
    /// Export the current identity history and bridge destination for a new member.
    Invite {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify an invitation and sign a membership request on the new device.
    Join {
        #[arg(long)]
        invite: PathBuf,
        /// Invitation digest received independently from the administrator.
        #[arg(long)]
        pin: String,
        #[arg(long)]
        key: PathBuf,
        /// Request an extra device for this existing member instead of a new membership.
        #[arg(long)]
        member: Option<String>,
        /// Destination for the local bridge configuration.
        #[arg(long)]
        config: PathBuf,
        /// Destination for the request to return to the chair.
        #[arg(long)]
        output: PathBuf,
    },
    /// As chair, confirm a new member and grant limited access on a live voter.
    Approve {
        #[arg(long)]
        config: PathBuf,
        /// Device peer ID confirmed with the applicant separately.
        #[arg(long)]
        peer: String,
        #[arg(long)]
        input: PathBuf,
        #[arg(long, default_value = "read", value_parser = ["read", "write"])]
        permission: String,
    },
    Serve {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        initialize: bool,
        /// Public endpoint offered to other authenticated voters.
        #[arg(long)]
        advertise_mcp: Option<String>,
    },
    Bridge {
        #[arg(long)]
        config: PathBuf,
    },
    /// Pull and run one eligible inline task on this device without becoming a voter.
    Work {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        task: Option<String>,
    },
    /// Continuously pull eligible tasks until interrupted.
    Watch {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value_t = 2000, value_parser = clap::value_parser!(u64).range(200..=10000))]
        poll_ms: u64,
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=16))]
        parallelism: u8,
    },
    /// Discover available resources across reviewed voter endpoints.
    Discover {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        candidates: Option<PathBuf>,
    },
    /// Select an available executor for a task and request execution once.
    Dispatch {
        #[arg(long)]
        config: PathBuf,
        /// JSON array of candidate bridge configurations.
        #[arg(long)]
        candidates: Option<PathBuf>,
        #[arg(long)]
        task: String,
    },
    /// Reconcile verified evidence replicas and drain retiring stores.
    RepairEvidence {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        once: bool,
    },
    /// Execute a pinned cross-federation delegation.
    Delegate {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        task: String,
    },
    /// Settle verified completions against pre-funded sessions.
    Settle {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        once: bool,
    },
    /// Derive a stable capability ID for the current partition set.
    PartitionId {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Route a grant, submission or revocation to its owning partition.
    PartitionApply {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        action: PathBuf,
    },
    /// Apply a JSON array in partition order with bounded cross-partition concurrency.
    PartitionBatch {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        actions: PathBuf,
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=32))]
        parallelism: u8,
    },
    /// Query a partition or run a task under its original capability.
    PartitionCall {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        capability: String,
        #[arg(long)]
        tool: String,
        #[arg(long)]
        arguments: PathBuf,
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
    /// Verify and print this voter's signed contribution report.
    Contributions {
        #[arg(long)]
        config: PathBuf,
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
    /// Prove a sum job locally or verify a stored proof by digest.
    #[cfg(feature = "zkvm")]
    Zkvm {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        job: PathBuf,
        #[arg(long)]
        store: PathBuf,
        /// Omit to generate a new proof.
        #[arg(long)]
        verify: Option<String>,
    },
    /// Store an artifact or evidence directory and print its Merkle digest.
    Store {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        bundle: PathBuf,
    },
    /// Export a verified bundle to a new directory.
    Fetch {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        output: PathBuf,
    },
    Artifact {
        #[arg(long)]
        config: PathBuf,
        #[command(flatten)]
        input: RegisterArtifactInput,
    },
    Claim {
        #[arg(long)]
        config: PathBuf,
        #[command(flatten)]
        input: ClaimAuthorshipInput,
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
                json!({"peer":key.peer_id().to_string(),"public_key":multibase::Base::Base64Pad.encode(key.public_key().to_bytes())})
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
        Command::Invite { config, output } => {
            enrollment::invite(config::read_json(&config)?, &output).await?;
        }
        Command::Join {
            invite,
            pin,
            key,
            member,
            config,
            output,
        } => {
            enrollment::join(&invite, &pin, &key, member.as_deref(), &config, &output)?;
        }
        Command::Approve {
            config,
            peer,
            input,
            permission,
        } => {
            enrollment::approve(
                config::read_json(&config)?,
                &peer,
                config::read_json(&input)?,
                &permission,
            )
            .await?;
        }
        Command::Serve {
            config,
            initialize,
            advertise_mcp,
        } => {
            let config = config::read_json::<config::NodeConfig>(&config)?;
            if initialize && config.join_voter.is_some() {
                return Err(Error::protocol(
                    "a joining voter cannot initialize the network",
                ));
            }
            let listener = tokio::net::TcpListener::bind(config.listen).await?;
            let runtime = Runtime::start_with_endpoint(config, advertise_mcp).await?;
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
        Command::Work { config, task } => println!(
            "{}",
            Box::pin(agentic::worker::work_once(
                config::read_json(&config)?,
                task.map(protocol::agentic::TaskId)
            ))
            .await?
        ),
        Command::Watch {
            config,
            poll_ms,
            parallelism,
        } => {
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            let stop = async move {
                tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
            };
            Box::pin(agentic::worker::work_pool_until(
                config::read_json(&config)?,
                std::time::Duration::from_millis(poll_ms),
                usize::from(parallelism),
                stop,
            ))
            .await?;
        }
        Command::Discover { config, candidates } => {
            let bridge = Bridge::new(config::read_json(&config)?)?;
            let report = match candidates {
                Some(path) => bridge.discover_workers(config::read_json(&path)?).await?,
                None => bridge.discover_network().await?,
            };
            println!("{report}");
        }
        Command::Dispatch {
            config,
            candidates,
            task,
        } => {
            let bridge = Bridge::new(config::read_json(&config)?)?;
            let peers = match candidates {
                Some(path) => config::read_json(&path)?,
                None => bridge.discover_voters().await?,
            };
            println!(
                "{}",
                Box::pin(bridge.dispatch_once(protocol::agentic::TaskId(task), peers)).await?
            );
        }
        Command::RepairEvidence { config, once } => {
            Box::pin(agentic::replication::run(&config, once)).await?
        }
        Command::Delegate { config, task } => println!(
            "{}",
            Box::pin(agentic::delegation::delegate(
                config::read_json(&config)?,
                protocol::agentic::TaskId(task)
            ))
            .await?
        ),
        Command::Settle { config, once } => {
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            let stop = async move {
                tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
            };
            Box::pin(agentic::settlement::run(
                config::read_json(&config)?,
                once,
                stop,
            ))
            .await?;
        }
        Command::PartitionId { config, name } => {
            let partitions = agentic::partitions::Partitions::new(config::read_json(&config)?)?;
            let id = partitions.capability(&name)?;
            println!(
                "{}",
                json!({"capability":id,"partition":partitions.index(&id)?})
            );
        }
        Command::PartitionApply { config, action } => {
            let partitions = agentic::partitions::Partitions::new(config::read_json(&config)?)?;
            println!(
                "{}",
                Box::pin(partitions.apply(config::read_json(&action)?)).await?
            );
        }
        Command::PartitionBatch {
            config,
            actions,
            parallelism,
        } => {
            let groups = agentic::partitions::Partitions::new(config::read_json(&config)?)?;
            let results =
                Box::pin(groups.batch(config::read_json(&actions)?, usize::from(parallelism)))
                    .await?;
            println!("{}", json!(results));
            if results.iter().any(|r| r["status"] != "committed") {
                return Err(Error::protocol(
                    "incomplete batch, check task state before retrying",
                ));
            }
        }
        Command::PartitionCall {
            config,
            capability,
            tool,
            arguments,
        } => {
            let partitions = agentic::partitions::Partitions::new(config::read_json(&config)?)?;
            println!(
                "{}",
                Box::pin(partitions.call(
                    &protocol::agentic::CapabilityId(capability),
                    &tool,
                    config::read_json(&arguments)?,
                ))
                .await?
            );
        }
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
        Command::Contributions { config } => println!(
            "{}",
            Bridge::new(config::read_json(&config)?)?
                .call("contributions", json!({}))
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
        #[cfg(feature = "zkvm")]
        Command::Zkvm {
            policy,
            job,
            store,
            verify,
        } => {
            let policy: agentic::zkvm::Policy = config::read_json(&policy)?;
            let job = config::read_json(&job)?;
            let id = if let Some(id) = verify {
                policy.verify(&job, &agentic::content::evidence(&store, &id)?)?;
                id
            } else {
                agentic::content::put_evidence(&store, &policy.prove(&job)?)?
            };
            println!("{id}");
        }
        Command::Store { store, bundle } => {
            println!("{}", agentic::content::put(&store, &bundle)?);
        }
        Command::Fetch {
            store,
            digest,
            output,
        } => {
            agentic::content::fetch(&store, &digest, &output)?;
        }
        Command::Artifact { config, input } => {
            let bridge = Bridge::new(config::read_json(&config)?)?;
            println!("{}", bridge.register_artifact(input).await?);
        }
        Command::Claim { config, input } => {
            let bridge = Bridge::new(config::read_json(&config)?)?;
            println!("{}", bridge.claim_authorship(input).await?);
        }
    }
    Ok(())
}
