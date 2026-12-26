mod support;

use agentic::{Error, Result, bridge::Bridge, config, worker::WorkerConfig};
use protocol::agentic::Action;
use serde_json::json;
use std::{collections::BTreeMap, time::Duration};
use support::{Net, tool, upstream};
use tokio::{process::Command, time::timeout};

async fn wait_for_offer(admin: &Bridge, expected: bool) -> Result<()> {
    timeout(Duration::from_secs(12), async {
        loop {
            let page = admin.call("worker_list", json!({})).await?;
            if page["workers"].as_array().ok_or(Error::Denied)?.len() == usize::from(expected) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .map_err(Error::protocol)?
}

#[tokio::test]
async fn watch_tracks_capacity_without_new_revisions_and_exits_on_term() -> Result<()> {
    let net = Net::start("watch-cli", 1, 1, Default::default()).await?;
    let admin = net.client(0, 0)?;
    admin
        .apply(Action::RegisterTool {
            tool: tool("echo", "local", [net.peer(1)].into(), &net.peer(0)),
        })
        .await?;
    let revision = support::snapshot(&admin).await?.revision;
    let path = net.directory.path().join("config.json");
    let beat = net.directory.path().join("beat.json");
    let cfg = WorkerConfig {
        bridge: net.client(1, 0)?.config,
        data_dir: net.directory.path().join("observer"),
        upstreams: BTreeMap::from([(
            "local".into(),
            upstream("http://127.0.0.1:8090/mcp".into(), &["echo"]),
        )]),
        resources: agentic::resources::Policy {
            heartbeat_file: Some(beat.clone()),
            ..Default::default()
        },
    };
    config::atomic_json(&path, &cfg)?;
    let write = |units: u64| -> Result<()> {
        config::atomic_json(
            &beat,
            &json!({"observed_ms":journal::journal::now_ms()?,"healthy":true,"capacity":{"execution":units}}),
        )
    };
    write(1)?;
    let mut process = Command::new(env!("CARGO_BIN_EXE_mistletoe"))
        .args(["watch", "--poll-ms", "200", "--config"])
        .arg(path)
        .kill_on_drop(true)
        .spawn()?;
    wait_for_offer(&admin, true).await?;
    write(0)?;
    wait_for_offer(&admin, false).await?;
    write(1)?;
    wait_for_offer(&admin, true).await?;
    let pid = process.id().ok_or(Error::Stopped)?;
    assert!(
        Command::new("kill")
            .arg("-TERM")
            .arg(pid.to_string())
            .status()
            .await?
            .success()
    );
    assert!(
        timeout(Duration::from_secs(10), process.wait())
            .await
            .map_err(Error::protocol)??
            .success()
    );
    wait_for_offer(&admin, false).await?;
    assert_eq!(support::snapshot(&admin).await?.revision, revision);
    net.close().await
}
