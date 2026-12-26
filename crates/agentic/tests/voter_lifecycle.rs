//! Exercise live membership through the same bridge and node endpoints as operators.
mod support;

use agentic::{Error, Result, bridge::Bridge, config::JoinVoter, replication};
use protocol::agentic::{Action, ToolId};
use serde_json::{Value, json};
use state::governance::ConsensusPeer;
use std::{collections::BTreeMap, net::TcpListener, time::Duration};
use support::{Host, Net, snapshot, tool};

type Voters = BTreeMap<u64, ConsensusPeer>;

fn update(revision: &Value, target: &Voters) -> Value {
    let members = target
        .iter()
        .map(
            |(id, node)| json!({"id":id.to_string(), "peer":node.peer, "addresses":node.addresses}),
        )
        .collect::<Vec<_>>();
    json!({"revision":revision,"members":members})
}

async fn settled(client: &Bridge, expected: &Voters) -> Result<Value> {
    let mut last = Value::Null;
    tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            last = match client.call("consensus_status", json!({})).await {
                Ok(status)
                    if status["converged"] == true && status["voters"] == json!(expected) =>
                {
                    return status;
                }
                Ok(status) => status,
                Err(error) => json!(error.to_string()),
            };
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .map_err(|_| Error::protocol(format!("voters did not converge: {last}")))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn online_expansion_and_retirement_keep_the_genesis_pin_and_service() -> Result<()> {
    let mut net = Net::start("lifecycle", 1, 2, Default::default()).await?;
    let owner = net.client(0, 0)?;
    let genesis = net.manifest.consensus().peers()?;
    let initial = settled(&owner, &genesis).await?;
    let mut expanded = genesis.clone();
    for index in 1..=2 {
        let id = index as u64 + 1;
        let p2p = TcpListener::bind("127.0.0.1:0")?;
        let listen = format!("/ip4/127.0.0.1/tcp/{}", p2p.local_addr()?.port());
        let peer = net.peer(index);
        expanded.insert(
            id,
            ConsensusPeer {
                addresses: vec![format!("{listen}/p2p/{peer}")],
                peer,
            },
        );
        let mut config = net.host(0)?.config.clone();
        config.key_file = net.paths[index].clone();
        config.data_dir = net.directory.path().join(format!("data-{index}"));
        config.listen = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        config.p2p_listen = vec![listen];
        config.join_voter = Some(JoinVoter {
            id,
            seeds: genesis.clone(),
        });
        drop(p2p);
        let host = Host::start(config).await?;
        net.hosts.push(Some(host));
    }

    let expand = update(&initial["revision"], &expanded);
    // Device enrollment and write access alone confer no voting authority.
    assert!(matches!(
        net.client(1, 0)?
            .call("consensus_set_members", expand.clone())
            .await,
        Err(Error::Denied)
    ));
    assert_eq!(
        owner.call("consensus_set_members", expand).await?["committed"],
        true
    );
    let active = settled(&owner, &expanded).await?;
    assert_eq!(
        net.host(0)?.runtime.federation.identity_sources().await,
        vec![net.keys[1].peer_id(), net.keys[2].peer_id()]
    );
    assert!(matches!(
        owner
            .call(
                "consensus_set_members",
                update(&initial["revision"], &genesis)
            )
            .await,
        Err(Error::Conflict)
    ));

    // Explicitly pin the new voters. Never edit the genesis voter list.
    assert!(net.client(0, 1).is_err());
    let mut config = owner.config.clone();
    config.node_peer = net.peer(1);
    config.endpoint = format!("http://{}/mcp", net.host(1)?.config.listen);
    config.pinned_voters = Some(expanded.clone());
    let joined = Bridge::new(config)?;
    assert_eq!(
        joined.config.manifest.application_pin()?,
        net.manifest.application_pin()?
    );
    assert_eq!(
        settled(&joined, &expanded).await?["revision"],
        active["revision"]
    );
    joined
        .apply(Action::RegisterTool {
            tool: tool("echo", "local", [net.peer(1)].into(), &net.peer(0)),
        })
        .await?;
    let restarted = net.stop(1).await?;
    net.resume(1, restarted).await?;
    let current = settled(&joined, &expanded).await?;
    assert!(
        snapshot(&joined)
            .await?
            .domain
            .agentic
            .tools
            .contains_key(&ToolId("echo".into()))
    );

    // Move the only copy from a dynamically admitted voter before retirement.
    // The controller gets just the original voter's endpoint and discovers the rest.
    let blob = b"evidence from a joining voter";
    let id = replication::write(&joined, blob).await?;
    let seed = net.directory.path().join("repair-seed.json");
    agentic::config::atomic_json(&seed, &owner.config)?;
    let policy = replication::Policy {
        seeds: vec![seed],
        discover: true,
        replicas: 1,
        digests: vec![id.clone()],
        draining: [net.peer(1), net.peer(2)].into(),
        interval_secs: 60,
        source_store: None,
    };
    assert_eq!(policy.reconcile().await?["complete"], true);
    assert_eq!(replication::read(&owner, &id).await?, blob);

    owner
        .call(
            "consensus_set_members",
            update(&current["revision"], &genesis),
        )
        .await?;
    let retired = settled(&owner, &genesis).await?;
    assert_eq!(retired["retired_ids"], json!(["2", "3"]));
    assert!(
        net.host(0)?
            .runtime
            .federation
            .identity_sources()
            .await
            .is_empty()
    );
    net.stop(1).await?;
    net.stop(2).await?;
    let checked = policy.reconcile().await?;
    assert_eq!(checked["active"], json!([net.peer(0)]));
    assert_eq!(checked["complete"], true);
    assert!(
        owner
            .call(
                "consensus_set_members",
                update(&retired["revision"], &expanded)
            )
            .await
            .is_err()
    );
    owner
        .apply(Action::RegisterTool {
            tool: tool("second", "local", [net.peer(0)].into(), &net.peer(0)),
        })
        .await?;
    assert_eq!(snapshot(&owner).await?.domain.agentic.tools.len(), 2);
    net.close().await
}
