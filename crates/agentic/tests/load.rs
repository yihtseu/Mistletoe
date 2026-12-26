//! Linux, one process with real HTTP and libp2p loopback traffic.
//! Process-local payload counters exclude headers, framing and transport overhead.
mod support;
use agentic::{Error, Result};
use openraft::RaftSnapshotBuilder;
use protocol::agentic::*;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    time::{Duration, Instant},
};
use support::*;

fn bytes(path: &Path) -> Result<u64> {
    let mut n = 0;
    for item in fs::read_dir(path)? {
        let item = item?;
        n += if item.file_type()?.is_dir() {
            bytes(&item.path())?
        } else {
            item.metadata()?.len()
        };
    }
    Ok(n)
}
fn memory() -> Result<u64> {
    fs::read_to_string("/proc/self/status")?
        .lines()
        .find(|s| s.starts_with("VmRSS:"))
        .and_then(|s| s.split_whitespace().nth(1))
        .ok_or(Error::Denied)?
        .parse()
        .map_err(Error::protocol)
}
fn parameter(name: &str, default: usize) -> Result<usize> {
    std::env::var(name).map_or(Ok(default), |s| s.parse().map_err(Error::protocol))
}
async fn setup(voters: usize, url: Option<String>) -> Result<Net> {
    let upstreams = url
        .map(|url| [("local".into(), upstream(url, &["echo"]))].into())
        .unwrap_or_default();
    let net = Net::start("load", voters, 1, upstreams).await?;
    let owner = net.client(0, 0)?;
    owner
        .apply(Action::RegisterTool {
            tool: tool(
                "echo",
                "local",
                BTreeSet::from([net.peer(0), net.peer(1)]),
                &net.peer(0),
            ),
        })
        .await?;
    let mut budget = grant("budget", &net.peer(voters), "echo", 1_000_000);
    budget.ttl_ms = MAX_GRANT_TTL_MS;
    owner.apply(Action::Grant { grant: budget }).await?;
    Ok(net)
}
async fn same_state(net: &Net, phase: &str) -> Result<()> {
    // A successful write may return before a particular follower applies it.
    // Fix the comparison point with a verified linearizable read while idle.
    let expected = snapshot(&net.client(0, 0)?).await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    for host in net.hosts.iter().flatten() {
        let cluster = host.runtime.federation.cluster().ok_or(Error::Denied)?;
        let mut events = cluster.store.watch();
        let actual = tokio::time::timeout_at(deadline, async {
            events
                .wait_for(|event| event.revision >= expected.revision)
                .await
                .map_err(Error::protocol)?;
            Ok::<_, Error>(cluster.store.state().await)
        })
        .await
        .map_err(|_| {
            let metrics = cluster.raft.metrics().borrow().clone();
            Error::protocol(format!(
                "{phase} timed out on voter {} at revision {} of {}, leader {:?}, last log {:?}, applied {:?}, snapshot {:?}, purged {:?}, status {:?}",
                cluster.id, events.borrow().revision, expected.revision, metrics.current_leader,
                metrics.last_log_index, metrics.last_applied, metrics.snapshot, metrics.purged,
                metrics.running_state
            ))
        })??;
        if actual != expected {
            return Err(Error::protocol(format!(
                "{phase} diverged on voter {} at revision {}, expected revision {}",
                cluster.id, actual.revision, expected.revision
            )));
        }
    }
    Ok(())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "Linux sustained voter matrix"]
async fn submissions() -> Result<()> {
    let count = parameter("MIST_TASKS", 100)?;
    assert!(count > 0);
    for voters in [3, 5, 7] {
        let mut net = setup(voters, None).await?;
        let client = net.client(voters, 0)?;
        let pin = net.manifest.trust()?.checkpoint().clone();
        let mut refreshed = Instant::now();
        for payload in [0, 8192] {
            let disk = bytes(net.directory.path())?;
            let sent = federation::consensus_payload_bytes();
            let http = http_payload_bytes();
            let start = Instant::now();
            let mut samples = vec![];
            let mut errors = vec![];
            for i in 0..count {
                if refreshed.elapsed() > Duration::from_secs(60) {
                    for host in net.hosts.iter().flatten() {
                        host.runtime.federation.confirm_identity(&pin).await?;
                    }
                    refreshed = Instant::now();
                }
                let mut action = submit(&format!("key-{payload}-{i}"), "budget", "echo");
                if let Action::Submit { arguments_json, .. } = &mut action {
                    *arguments_json = json!({"data":"a".repeat(payload)}).to_string();
                }
                let now = Instant::now();
                match client.apply(action).await {
                    Ok(_) => samples.push(now.elapsed().as_micros() as u64),
                    Err(error) => errors.push(error.to_string()),
                }
            }
            let elapsed = start.elapsed().as_secs_f64();
            let consensus = federation::consensus_payload_bytes() - sent;
            let client_bytes = http_payload_bytes() - http;
            let traffic = consensus + client_bytes;
            same_state(&net, "submission batch").await?;
            let growth = bytes(net.directory.path())? as i64 - disk as i64;
            samples.sort_unstable();
            let n = samples.len();
            let percentile = |p: usize| {
                samples
                    .get((p * n).div_ceil(100).saturating_sub(1))
                    .copied()
            };
            let rss = memory()?;
            let last = voters - 1;
            let mut store = net
                .host(last)?
                .runtime
                .federation
                .cluster()
                .ok_or(Error::Denied)?
                .store
                .clone();
            let now = Instant::now();
            let size = store
                .build_snapshot()
                .await
                .map_err(Error::protocol)?
                .snapshot
                .get_ref()
                .len();
            let creation = now.elapsed().as_micros() as u64;
            drop(store);
            let config = net.stop(last).await?;
            let now = Instant::now();
            net.resume(last, config).await?;
            snapshot(&net.client(last, last)?).await?;
            same_state(&net, "snapshot reopen").await?;
            println!(
                "{}",
                json!({"voters":voters,"payload":payload,"tasks":n,"seconds":elapsed,"tasks_per_s":n as f64/elapsed,"p50_us":percentile(50),"p95_us":percentile(95),"p99_us":percentile(99),"errors":errors.len(),"first_error":errors.first(),"rss_kib":rss,"disk_bytes_per_task":growth.checked_div(n as i64),"network_payload_bytes":traffic,"consensus_bytes":consensus,"http_bytes":client_bytes,"snapshot_bytes":size,"snapshot_us":creation,"recovery_ms":now.elapsed().as_millis() as u64})
            );
            assert!(errors.is_empty());
            assert!(
                client_bytes > (payload * n) as u64 && consensus > 0,
                "no observable loopback traffic"
            );
        }
        net.close().await?;
    }
    Ok(())
}

/// The test controls a fixed identity log. Reconfirm only the original pinned head.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "24 hour multi-executor soak"]
async fn soak() -> Result<()> {
    use axum::{Json, Router, routing::post};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let effects = Arc::new(AtomicUsize::new(0));
    let seen = effects.clone();
    let router = Router::new().route(
        "/mcp",
        post(move |Json(request): Json<Value>| {
            seen.fetch_add(1, Ordering::SeqCst);
            async move {
                Json(protocol::mcp_success(
                    request["id"].clone(),
                    json!({"content":[{"type":"text","text":"ok"}]}),
                ))
            }
        }),
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", socket.local_addr()?);
    let external = tokio::spawn(async move { axum::serve(socket, router).await });
    let mut net = setup(3, Some(url)).await?;
    let clients = [net.client(3, 0)?, net.client(3, 1)?];
    let pin = net.manifest.trust()?.checkpoint().clone();
    let mut offline = Some(net.stop(2).await?);
    let start = Instant::now();
    let duration = Duration::from_secs(parameter("MIST_SOAK_SECONDS", 86400)? as u64);
    let mut count = 0;
    let mut errors = 0;
    let mut refreshed = start;
    let mut restarted = false;
    while start.elapsed() < duration || !restarted {
        if refreshed.elapsed() > Duration::from_secs(60) {
            for host in net.hosts.iter().flatten() {
                host.runtime.federation.confirm_identity(&pin).await?;
            }
            refreshed = Instant::now();
        }
        let client = &clients[count % 2];
        let key = format!("soak-{count}");
        let task = task_id(&net.peer(3), &key);
        let mut attempts = 0;
        loop {
            match client.apply(submit(&key, "budget", "echo")).await {
                Ok(_) => break,
                Err(error) => {
                    errors += 1;
                    eprintln!("submission {count}: {error}");
                    attempts += 1;
                    if attempts >= 5 {
                        return Err(error);
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
        let result = client.call("task_execute", json!({"task":task})).await?;
        assert_eq!(result["task"]["state"]["state"], "succeeded", "{result}");
        count += 1;
        assert_eq!(effects.load(Ordering::SeqCst), count);
        if !restarted {
            let metrics = net
                .host(0)?
                .runtime
                .federation
                .cluster()
                .ok_or(Error::Denied)?
                .raft
                .metrics()
                .borrow()
                .clone();
            if metrics.purged.is_some_and(|id| id.index > 10) {
                net.resume(2, offline.take().ok_or(Error::Denied)?).await?;
                same_state(&net, "rejoin after compaction").await?;
                let config = net.stop(2).await?;
                net.resume(2, config).await?;
                snapshot(&net.client(2, 2)?).await?;
                same_state(&net, "restart after catch-up").await?;
                restarted = true;
                println!(
                    "purged={:?} rejoined_and_restarted_at={count}",
                    metrics.purged
                );
            } else if count > 100 {
                return Err(Error::protocol("expected log compaction"));
            }
        } else {
            tokio::time::sleep(
                Duration::from_secs(240).min(duration.saturating_sub(start.elapsed())),
            )
            .await;
        }
        if count.is_multiple_of(10) {
            println!(
                "elapsed={:?} tasks={count} submission_errors={errors}",
                start.elapsed()
            );
        }
    }
    same_state(&net, "final convergence").await?;
    let state = snapshot(&clients[0]).await?;
    let grant = &state.domain.agentic.capabilities[&CapabilityId("budget".into())];
    assert_eq!((grant.used_calls, grant.reserved_calls), (count as u64, 0));
    println!(
        "elapsed={:?} tasks={count} submission_errors={errors}",
        start.elapsed()
    );
    net.close().await?;
    external.abort();
    Ok(())
}
