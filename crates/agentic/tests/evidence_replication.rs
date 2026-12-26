mod support;

use agentic::{Result, adaptive::Function, replication};
use serde_json::json;
use support::{Net, snapshot};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicate_private_evidence_between_voters_and_verify_after_restart() -> Result<()> {
    let mut net = Net::start("evidence", 3, 0, Default::default()).await?;
    let source = net.client(0, 0)?;
    let target = net.client(0, 1)?;
    let ordinary = net.client(2, 0)?;
    let data = vec![0xfa; 130 * 1024];
    let digest = replication::write(&source, &data).await?;
    assert_eq!(digest, protocol::digest(&data));
    assert!(replication::read(&ordinary, &digest).await.is_err());
    assert!(replication::write(&ordinary, b"secret").await.is_err());
    assert!(replication::read(&target, &digest).await.is_err());
    assert!(
        replication::replicate(&source, &source, &digest)
            .await
            .is_err()
    );
    assert_eq!(
        replication::replicate(&source, &target, &digest).await?,
        data.len()
    );
    assert_eq!(replication::write(&target, &data).await?, digest);
    assert!(
        target
            .call("evidence_get", json!({"digest":"../foo"}))
            .await
            .is_err()
    );
    let config = net.stop(1).await?;
    let file = config
        .data_dir
        .join("replica-evidence")
        .join(format!("{digest}.evidence"));
    net.resume(1, config).await?;
    snapshot(&target).await?;
    assert_eq!(replication::read(&target, &digest).await?, data);
    std::fs::write(file, b"changed")?;
    assert!(replication::read(&target, &digest).await.is_err());
    assert!(replication::write(&target, &data).await.is_err());
    let mut config = net.stop(1).await?;
    config.resources.owner_limits.insert(Function::Storage, 0);
    net.resume(1, config).await?;
    snapshot(&target).await?;
    assert!(replication::write(&target, b"disabled").await.is_err());
    net.close().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn continuous_repair_migrates_before_retirement_and_preserves_corrupt_bytes() -> Result<()> {
    use agentic::{Error, config};
    use std::time::Duration;
    use tokio::{
        process::Command,
        time::{sleep, timeout},
    };

    let net = Net::start("repair", 3, 0, Default::default()).await?;
    let seed = net.client(0, 0)?;
    let first = net.client(0, 1)?;
    let second = net.client(0, 2)?;
    let bytes = b"reviewed evidence";
    let digest = replication::write(&seed, bytes).await?;
    let root = net.directory.path();
    let config = root.join("bridge.json");
    config::atomic_json(&config, &seed.config)?;
    let policy = root.join("repair.json");
    let mut settings = json!({
        "seeds":[config],"discover":true,"digests":[digest],"replicas":2,
        "draining":[net.peer(0)],"interval_secs":1
    });
    config::atomic_json(&policy, &settings)?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_mistletoe"))
        .args(["repair-evidence", "--config"])
        .arg(&policy)
        .kill_on_drop(true)
        .spawn()?;
    let healed = || async {
        timeout(Duration::from_secs(40), async {
            loop {
                if replication::read(&first, &digest).await.as_deref().ok() == Some(bytes)
                    && replication::read(&second, &digest).await.as_deref().ok() == Some(bytes)
                {
                    break;
                }
                sleep(Duration::from_millis(300)).await;
            }
        })
        .await
        .map_err(Error::protocol)
    };
    healed().await?;
    // The retiring source remains intact. A later sweep repairs both kinds of damage.
    assert_eq!(replication::read(&seed, &digest).await?, bytes);
    let folder = net.host(1)?.config.data_dir.join("replica-evidence");
    std::fs::write(folder.join(format!("{digest}.evidence")), b"damaged")?;
    let missing = net
        .host(2)?
        .config
        .data_dir
        .join("replica-evidence")
        .join(format!("{digest}.evidence"));
    std::fs::rename(missing, root.join("removed-copy"))?;
    healed().await?;
    child.kill().await?;
    let backups = std::fs::read_dir(folder)?.collect::<std::io::Result<Vec<_>>>()?;
    assert!(backups.iter().any(
        |entry| entry.file_name().to_string_lossy().contains(".corrupt-")
            && std::fs::read(entry.path()).is_ok_and(|data| data == b"damaged")
    ));
    settings["digests"] = json!([protocol::digest(b"missing everywhere")]);
    config::atomic_json(&policy, &settings)?;
    assert!(replication::run(&policy, true).await.is_err());
    net.close().await
}
