//! Real loopback voters with separate roots, agents, journals and budgets.
mod support;

use agentic::{Error, Result, partitions::Partitions};
use protocol::agentic::{Action, CapabilityId, TaskState, task_id};
use std::time::{Duration, Instant};
use support::{Net, grant, snapshot, submit, tool};

async fn group(index: usize, voters: usize) -> Result<Net> {
    let net = Net::start(&format!("partition-{index}"), voters, 1, Default::default()).await?;
    net.client(0, 0)?
        .apply(Action::RegisterTool {
            tool: tool("echo", "local", [net.peer(0)].into(), &net.peer(0)),
        })
        .await?;
    Ok(net)
}

fn routes(nets: &[Net], as_agent: bool) -> Result<Partitions> {
    let mut configs = Vec::new();
    for net in nets {
        let signer = if as_agent { net.keys.len() - 1 } else { 0 };
        configs.push(net.client(signer, 0)?.config);
    }
    Partitions::new(configs)
}

async fn issue(owner: &Partitions, net: &Net, index: usize, calls: u64) -> Result<CapabilityId> {
    // Pick a real deterministic capability for this group without duplicating
    // the routing algorithm in the test.
    for n in 0..1024 {
        let id = owner.capability(&format!("budget-{n}"))?;
        if owner.index(&id)? != index {
            continue;
        }
        let grant = grant(&id.0, &net.peer(net.keys.len() - 1), "echo", calls);
        let result = owner.apply(Action::Grant { grant }).await?;
        assert_eq!(result["committed"], true);
        assert_eq!(result["partition"], index);
        assert_eq!(result["application_pin"], net.manifest.application_pin()?);
        return Ok(id);
    }
    Err(Error::NotFound)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expansion_retries_and_outages_preserve_the_original_budget() -> Result<()> {
    let mut nets = vec![group(0, 1).await?];
    let original = routes(&nets, false)?;
    let first = issue(&original, &nets[0], 0, 3).await?;
    let submit_first = submit("original", &first.0, "echo");
    let first_agent = nets[0].peer(1);
    let task = task_id(&first_agent, "original");
    let initial = routes(&nets, true)?.apply(submit_first.clone()).await?;
    assert_eq!(initial["task"], task.0);
    assert_eq!(initial["partition"], 0);

    nets.push(group(1, 1).await?);
    let owner = routes(&nets, false)?;
    let agent = routes(&nets, true)?;
    let second = issue(&owner, &nets[1], 1, 3).await?;
    assert_eq!(agent.index(&first)?, 0);
    assert_eq!(agent.index(&second)?, 1);
    assert!(original.index(&second).is_err());
    let mut reversed = [nets[1].client(1, 0)?.config, nets[0].client(1, 0)?.config];
    let swapped = Partitions::new(reversed.to_vec())?;
    assert!(swapped.index(&first).is_err());
    reversed[1] = reversed[0].clone();
    assert!(Partitions::new(reversed.to_vec()).is_err());

    // The routing ID carries no permission. Signing as the owner does not
    // authorize a submission against the agent's grant.
    assert!(
        owner
            .apply(submit("wrong-signer", &first.0, "echo"))
            .await
            .is_err()
    );
    // Validate the complete routing plan before sending any of it.
    assert!(
        agent
            .batch(
                vec![
                    submit("must-not-commit", &second.0, "echo"),
                    submit("invalid", "missing-route", "echo"),
                ],
                2
            )
            .await
            .is_err()
    );
    let stopped = nets[0].stop(0).await?;
    let reports = tokio::time::timeout(
        Duration::from_secs(10),
        agent.batch(
            vec![
                submit("offline", &first.0, "echo"),
                submit("survivor", &second.0, "echo"),
                submit("blocked", &first.0, "echo"),
            ],
            2,
        ),
    )
    .await
    .map_err(Error::protocol)??;
    assert_eq!(reports.len(), 3);
    assert_eq!(reports[0]["status"], "unconfirmed");
    assert_eq!(reports[0]["partition"], 0);
    assert_eq!(reports[2]["status"], "skipped");
    let other = &reports[1];
    assert_eq!(other["status"], "committed");
    assert_eq!(other["partition"], 1);
    assert_eq!(
        other["application_pin"],
        nets[1].manifest.application_pin()?
    );

    nets[0].resume(0, stopped).await?;
    snapshot(agent.bridge(&first)?).await?;
    let retried = agent.apply(submit_first).await?;
    assert_eq!(retried["task"], task.0);
    assert_eq!(retried["application_pin"], initial["application_pin"]);
    owner
        .apply(Action::Revoke {
            capability: first.clone(),
        })
        .await?;
    assert!(
        agent
            .apply(submit("revoked", &first.0, "echo"))
            .await
            .is_err()
    );
    agent.apply(submit("still-open", &second.0, "echo")).await?;

    let left = snapshot(owner.bridge(&first)?).await?.domain.agentic;
    let right = snapshot(owner.bridge(&second)?).await?.domain.agentic;
    assert_eq!(left.tasks.len(), 1);
    assert_eq!(left.tasks[&task].actor, first_agent);
    assert_eq!(left.capabilities.len(), 1);
    assert!(left.capabilities[&first].revoked);
    assert_eq!(left.capabilities[&first].reserved_calls, 1);
    assert_eq!(right.tasks.len(), 2);
    assert_eq!(right.capabilities.len(), 1);
    assert_eq!(right.capabilities[&second].reserved_calls, 2);
    for key in ["survivor", "still-open"] {
        let id = task_id(&nets[1].peer(1), key);
        assert_eq!(right.tasks[&id].state, TaskState::Queued);
        assert_eq!(right.tasks[&id].capability, second);
    }
    for net in nets {
        net.close().await?;
    }
    Ok(())
}

fn count(name: &str, default: usize) -> Result<usize> {
    match std::env::var(name) {
        Ok(raw) => raw.parse().map_err(Error::protocol),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(error) => Err(Error::protocol(error)),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "real loopback Raft groups and signed HTTP submissions"]
async fn parallel_submissions() -> Result<()> {
    let groups = count("MIST_PARTITIONS", 2)?;
    let voters = count("MIST_PARTITION_VOTERS", 3)?;
    let per_group = count("MIST_PARTITION_TASKS", 5)?;
    if !(1..=8).contains(&groups)
        || !matches!(voters, 1 | 3 | 5 | 7)
        || !(1..=protocol::agentic::MAX_TASKS).contains(&per_group)
    {
        return Err(Error::Capacity);
    }
    let mut nets = Vec::new();
    for index in 0..groups {
        nets.push(group(index, voters).await?);
    }
    let owner = routes(&nets, false)?;
    let agent = routes(&nets, true)?;
    let mut ids = Vec::new();
    for (index, net) in nets.iter().enumerate() {
        ids.push(issue(&owner, net, index, per_group as u64).await?);
    }
    let begun = Instant::now();
    let submissions = ids.iter().enumerate().map(|(index, id)| {
        let agent = &agent;
        async move {
            let mut times = Vec::new();
            for n in 0..per_group {
                let action = submit(&format!("task-{index}-{n}"), &id.0, "echo");
                let start = Instant::now();
                let committed = agent.apply(action).await?;
                times.push(start.elapsed().as_micros() as u64);
                assert_eq!(committed["committed"], true);
                assert_eq!(committed["partition"], index);
            }
            Ok::<_, Error>(times)
        }
    });
    let samples = futures::future::try_join_all(submissions).await?;
    let elapsed = begun.elapsed().as_secs_f64();
    let mut times = samples.into_iter().flatten().collect::<Vec<_>>();
    times.sort_unstable();
    for (index, id) in ids.iter().enumerate() {
        let state = snapshot(owner.bridge(id)?).await?.domain.agentic;
        assert_eq!(state.tasks.len(), per_group);
        assert_eq!(state.capabilities[id].reserved_calls, per_group as u64);
        for n in 0..per_group {
            let task = task_id(&nets[index].peer(voters), &format!("task-{index}-{n}"));
            assert_eq!(state.tasks[&task].capability, *id);
        }
    }
    for net in nets {
        net.close().await?;
    }
    let percentile = |p: usize| times[(times.len() * p).div_ceil(100) - 1] as f64 / 1_000.0;
    println!(
        "{}",
        serde_json::json!({
            "partitions":groups, "voters_per_partition":voters, "committed":times.len(),
            "elapsed_seconds":elapsed, "submissions_per_second":times.len() as f64 / elapsed,
            "p50_ms":percentile(50), "p95_ms":percentile(95),
        })
    );
    Ok(())
}

#[tokio::test]
async fn shutdown_waits_for_the_last_router_clone() -> Result<()> {
    let net = group(0, 1).await?;
    let router = net.host(0)?.runtime.router();
    let (closed, ()) = tokio::join!(net.close(), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(router);
    });
    closed
}
