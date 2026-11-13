use authority::journal::{Command, SignedCommand, TrustedCommand};
use federation::prelude::*;
use protocol::{Error, TrustAction, agentic::*};
use state::{agentic::Agentic, governance::Action as Governance};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Duration,
};

fn configuration(
    key: &Identity,
    genesis: &TrustGenesis,
    peers: &[String],
    directory: &Path,
    index: usize,
) -> Result<Config<Agentic>> {
    let mut config = Config::new(
        key.clone(),
        genesis.clone(),
        Storage {
            trust: directory.join(format!("trust-{index}")),
            journal: directory.join(format!("journal-{index}")),
        },
    )?;
    config.binding.audience = peers
        .first()
        .ok_or(Error::Denied)?
        .rsplit("/p2p/")
        .next()
        .ok_or(Error::Denied)?
        .into();
    config.binding.service = "agentic".into();
    let mut listen: node::Multiaddr = peers[index].parse().map_err(Error::protocol)?;
    listen.pop();
    config.network.listen = vec![listen];
    config.consensus = Some(ConsensusConfig {
        members: peers.to_vec(),
    });
    Ok(config)
}
async fn ready(nodes: &[&Federation<Agentic>], actor: identity::PeerId) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let mut complete = true;
            for node in nodes {
                if node.authority().response(actor).await.is_err() {
                    complete = false;
                }
            }
            if complete {
                return Ok::<(), Error>(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(Error::protocol)?
}

#[tokio::test]
async fn agentic_commands_replicate_with_key_ownership_and_survive_leader_replacement() -> Result<()>
{
    let keys = [
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    ];
    let agent = Identity::generate();
    let directory = tempfile::tempdir()?;
    let namespace = Namespace::new("agentic", 1)?;
    let (genesis, pin) = GenesisBuilder::new(namespace.clone(), 1)
        .founder(keys[0].peer_id(), "operators", keys[0].public_key())
        .build()?;
    let sockets = (0..keys.len())
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0"))
        .collect::<std::io::Result<Vec<_>>>()?;
    let peers = sockets
        .iter()
        .zip(&keys)
        .map(|(socket, key)| {
            Ok(format!(
                "/ip4/127.0.0.1/tcp/{}/p2p/{}",
                socket.local_addr()?.port(),
                key.peer_id()
            ))
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    drop(sockets);
    let first = Federation::start(configuration(
        &keys[0],
        &genesis,
        &peers,
        directory.path(),
        0,
    )?)
    .await?;
    let second = Federation::start(configuration(
        &keys[1],
        &genesis,
        &peers,
        directory.path(),
        1,
    )?)
    .await?;
    let third = Federation::start(configuration(
        &keys[2],
        &genesis,
        &peers,
        directory.path(),
        2,
    )?)
    .await?;
    let mut trust = TrustState::new_with_namespace(&genesis, &pin, namespace.clone())?;
    let mut actions = Vec::new();
    for key in [&keys[1], &keys[2], &agent] {
        actions.push((
            TrustAction::ConfirmMember {
                member: key.peer_id().to_string(),
                club: "operators".into(),
                device: Some(key.peer_id().to_string()),
                evidence: "manual".into(),
                verifier: None,
            },
            Some(key),
        ));
    }
    actions.push((
        TrustAction::RegisterService {
            service: "agentic".into(),
            audience: keys[0].peer_id().to_string(),
            club: "operators".into(),
        },
        None,
    ));
    for (index, key) in keys.iter().chain(std::iter::once(&agent)).enumerate() {
        actions.push((
            TrustAction::GrantPermission {
                id: format!("agentic-{index}"),
                member: key.peer_id().to_string(),
                service: "agentic".into(),
                permission: if index == 0 { "admin" } else { "write" }.into(),
            },
            None,
        ));
    }
    for (action, cosigner) in actions {
        let mut draft = RecordBuilder::new(&trust, action);
        draft.sign(&keys[0])?;
        if let Some(signer) = cosigner {
            draft.sign(signer)?;
        }
        let record = draft.finish()?;
        first.append_identity(record.clone()).await?;
        trust.apply(&record)?;
    }
    second.synchronize(first.node().peer_id()).await?;
    third.synchronize(first.node().peer_id()).await?;
    first.cluster().ok_or(Error::Denied)?.initialize().await?;
    ready(&[&first, &second, &third], keys[0].peer_id()).await?;
    let tool = ToolId("echo".into());
    let capability = CapabilityId("agent-budget".into());
    first
        .authority()
        .apply(
            &keys[0],
            Governance::Domain(Action::RegisterTool {
                tool: Tool {
                    id: tool.clone(),
                    service: "echo".into(),
                    name: "echo".into(),
                    description: "An executor-owned tool".into(),
                    input_schema: r#"{"type":"object"}"#.parse().map_err(Error::protocol)?,
                    executors: keys.iter().map(|key| key.peer_id().to_string()).collect(),
                    allowed_owners: BTreeSet::from([keys[0].peer_id().to_string()]),
                    units: 1,
                    requires_approval: true,
                    enabled: true,
                },
            }),
        )
        .await?;
    first
        .authority()
        .apply(
            &keys[0],
            Governance::Domain(Action::Grant {
                grant: Grant {
                    id: capability.clone(),
                    agent: agent.peer_id().to_string(),
                    tools: BTreeSet::from([tool.clone()]),
                    fixed_arguments: BTreeMap::new(),
                    max_calls: 2,
                    max_units: 2,
                    ttl_ms: 60000,
                },
            }),
        )
        .await?;
    let response = second.authority().response(agent.peer_id()).await?;
    let state = response.state.ok_or(Error::Denied)?;
    let proof = response.proof.ok_or(Error::Denied)?;
    let history = second.authority().identity_history(agent.peer_id()).await?;
    assert_eq!(history.records.len(), trust.checkpoint().sequence as usize);
    let command = SignedCommand::sign_with_namespace(
        &agent,
        TrustedCommand {
            genesis: proof.genesis_hash,
            previous: proof.head.ok_or(Error::Denied)?,
            identity: trust.checkpoint().clone(),
            command: Command {
                revision: state.revision,
                expires_ms: proof.observed_ms + 30000,
                action: Governance::<Agentic>::Domain(Action::Submit {
                    key: "run".into(),
                    capability,
                    tool,
                    arguments_json: r#"{"value":1.5}"#.into(),
                    ttl_ms: 30000,
                }),
            },
        },
        &namespace,
    )?;
    assert!(
        second
            .authority()
            .execute_signed(keys[0].peer_id(), command.clone())
            .await
            .is_err()
    );
    second
        .authority()
        .execute_signed(agent.peer_id(), command)
        .await?;
    let task = task_id(&agent.peer_id().to_string(), "run");
    first
        .authority()
        .apply(
            &keys[0],
            Governance::Domain(Action::Approve { task: task.clone() }),
        )
        .await?;
    let claim = Governance::Domain(Action::Claim {
        task: task.clone(),
        lease_ms: 10000,
    });
    let (a, b) = tokio::join!(
        first.authority().apply(&keys[0], claim.clone()),
        second.authority().apply(&keys[1], claim)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let worker = if a.is_ok() { &keys[0] } else { &keys[1] };
    third
        .authority()
        .apply(
            worker,
            Governance::Domain(Action::Start {
                task: task.clone(),
                attempt: 1,
            }),
        )
        .await?;
    third
        .authority()
        .apply(
            worker,
            Governance::Domain(Action::Complete {
                task: task.clone(),
                attempt: 1,
                receipt: Receipt {
                    output_json: r#"{"value":1.5}"#.into(),
                    is_error: false,
                },
            }),
        )
        .await?;
    let nodes = [first, second, third];
    let leader = nodes
        .iter()
        .position(|node| node.authority().effect_epoch().is_some())
        .ok_or(Error::Denied)?;
    let mut remaining = Vec::new();
    for (index, node) in nodes.into_iter().enumerate() {
        if index == leader {
            node.shutdown().await;
            node.join().await?;
        } else {
            remaining.push(node);
        }
    }
    let references = remaining.iter().collect::<Vec<_>>();
    ready(&references, keys[0].peer_id()).await?;
    remaining[0]
        .authority()
        .apply(
            &keys[0],
            Governance::Domain(Action::Revoke {
                capability: CapabilityId("agent-budget".into()),
            }),
        )
        .await?;
    let restarted = Federation::start(configuration(
        &keys[leader],
        &genesis,
        &peers,
        directory.path(),
        leader,
    )?)
    .await?;
    remaining.push(restarted);
    ready(&remaining.iter().collect::<Vec<_>>(), agent.peer_id()).await?;
    for node in &remaining {
        let snapshot = node
            .authority()
            .response(agent.peer_id())
            .await?
            .state
            .ok_or(Error::Denied)?;
        assert!(matches!(
            snapshot.domain.tasks[&task].state,
            TaskState::Succeeded { .. }
        ));
        assert!(snapshot.domain.capabilities[&CapabilityId("agent-budget".into())].revoked);
    }
    for node in &remaining {
        node.shutdown().await;
    }
    for node in remaining {
        node.join().await?;
    }
    Ok(())
}
