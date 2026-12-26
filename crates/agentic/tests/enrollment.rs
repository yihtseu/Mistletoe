mod support;
use agentic::{Error, Result, SERVICE, bridge::Bridge, config};
use federation::Identity;
use serde_json::Value;
use std::path::Path;
use support::Net;

async fn cli(directory: &Path, args: &[&str], success: bool) -> Result<Value> {
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_mistletoe"))
        .current_dir(directory)
        .args(args)
        .output()
        .await?;
    assert_eq!(
        output.status.success(),
        success,
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    if success && !output.stdout.is_empty() {
        serde_json::from_slice(&output.stdout).map_err(Error::protocol)
    } else {
        Ok(Value::Null)
    }
}

#[tokio::test]
async fn live_chair_approval_keeps_device_key_local_and_rejects_stale_requests() -> Result<()> {
    let net = Net::start("admit", 1, 0, Default::default()).await?;
    let directory = net.directory.path();
    let admin = net.client(0, 0)?;
    config::atomic_json(&directory.join("admin.json"), &admin.config)?;
    let invite = cli(
        directory,
        &[
            "invite",
            "--config",
            "admin.json",
            "--output",
            "invite.json",
        ],
        true,
    )
    .await?;
    let pin = invite["pin"].as_str().ok_or(Error::Denied)?;
    let invitation = std::fs::read_to_string(directory.join("invite.json"))?;
    assert!(!invitation.contains("key_file"));
    let device = Identity::generate();
    device.save_new(directory.join("device.key"))?;
    let peer = device.peer_id().to_string();
    let join = |pin| {
        [
            "join",
            "--invite",
            "invite.json",
            "--pin",
            pin,
            "--key",
            "device.key",
            "--config",
            "local.json",
            "--output",
            "request.json",
        ]
    };
    cli(directory, &join("incorrect"), false).await?;
    assert!(!directory.join("local.json").exists());
    assert_eq!(cli(directory, &join(pin), true).await?["peer"], peer);
    let member = Bridge::new(config::read_json(&directory.join("local.json"))?)?;
    assert!(member.snapshot().await.is_err());
    let other = Identity::generate();
    other.save_new(directory.join("other.key"))?;
    cli(
        directory,
        &[
            "join",
            "--invite",
            "invite.json",
            "--pin",
            pin,
            "--key",
            "other.key",
            "--config",
            "other.json",
            "--output",
            "other-request.json",
        ],
        true,
    )
    .await?;
    let other_peer = other.peer_id().to_string();
    let approve = |peer, request| {
        [
            "approve",
            "--config",
            "admin.json",
            "--peer",
            peer,
            "--input",
            request,
        ]
    };
    cli(directory, &approve(&other_peer, "request.json"), false).await?;
    let args = approve(&peer, "request.json");
    cli(directory, &args, true).await?;
    cli(directory, &args, true).await?;
    cli(
        directory,
        &approve(&other_peer, "other-request.json"),
        false,
    )
    .await?;
    let (_, history) = member.snapshot().await?;
    assert_eq!(history.records.len(), net.manifest.records.len() + 2);
    let trust = net.manifest.verify_history(&history)?;
    assert_eq!(trust.member_for_device(&peer), Some(peer.as_str()));
    assert!(trust.permits(&peer, &net.manifest.audience, SERVICE, "read"));
    assert!(!trust.permits(&peer, &net.manifest.audience, SERVICE, "write"));
    assert!(!trust.permits(&peer, &net.manifest.audience, SERVICE, "admin"));
    net.close().await
}

#[tokio::test]
async fn second_device_needs_the_existing_members_signature() -> Result<()> {
    let net = Net::start("extra-device", 1, 1, Default::default()).await?;
    let directory = net.directory.path();
    let admin = net.client(0, 0)?;
    config::atomic_json(&directory.join("admin.json"), &admin.config)?;
    config::atomic_json(&directory.join("manifest.json"), &net.manifest)?;
    let invite = cli(
        directory,
        &[
            "invite",
            "--config",
            "admin.json",
            "--output",
            "invite.json",
        ],
        true,
    )
    .await?;
    let pin = invite["pin"].as_str().ok_or(Error::Denied)?;
    let device = Identity::generate();
    device.save_new(directory.join("device.key"))?;
    let member = net.peer(1);
    cli(
        directory,
        &[
            "join",
            "--invite",
            "invite.json",
            "--pin",
            pin,
            "--key",
            "device.key",
            "--member",
            &member,
            "--config",
            "local.json",
            "--output",
            "request.json",
        ],
        true,
    )
    .await?;
    let append = |name| {
        [
            "call",
            "--config",
            "admin.json",
            "--tool",
            "identity_append",
            "--arguments",
            name,
        ]
    };
    cli(directory, &append("request.json"), false).await?;
    cli(
        directory,
        &[
            "cosign",
            "--key",
            "1.key",
            "--manifest",
            "manifest.json",
            "--input",
            "request.json",
            "--output",
            "signed.json",
        ],
        true,
    )
    .await?;
    cli(directory, &append("signed.json"), true).await?;
    let local = Bridge::new(config::read_json(&directory.join("local.json"))?)?;
    let (_, history) = local.snapshot().await?;
    assert_eq!(history.records.len(), net.manifest.records.len() + 1);
    assert_eq!(
        net.manifest
            .verify_history(&history)?
            .member_for_device(&device.peer_id().to_string()),
        Some(member.as_str())
    );
    net.close().await
}

#[tokio::test]
async fn missing_grant_resumes_after_confirmed_membership() -> Result<()> {
    let net = Net::start("resume-admission", 1, 0, Default::default()).await?;
    let directory = net.directory.path();
    let admin = net.client(0, 0)?;
    config::atomic_json(&directory.join("admin.json"), &admin.config)?;
    let device = Identity::generate();
    let peer = device.peer_id().to_string();
    let trust = net.manifest.trust()?;
    let mut request = federation::RecordBuilder::confirm_member(
        &trust,
        &peer,
        &net.manifest.group,
        Some(device.peer_id()),
        "manual",
    );
    request.sign(&device)?;
    config::create_json(&directory.join("request.json"), request.record())?;
    request.sign(&net.keys[0])?;
    admin
        .call("identity_append", serde_json::json!(request.finish()?))
        .await?;
    cli(
        directory,
        &[
            "approve",
            "--config",
            "admin.json",
            "--input",
            "request.json",
            "--peer",
            &peer,
            "--permission",
            "write",
        ],
        true,
    )
    .await?;
    let (_, history) = admin.snapshot().await?;
    assert_eq!(history.records.len(), net.manifest.records.len() + 2);
    assert!(net.manifest.verify_history(&history)?.permits(
        &peer,
        &net.manifest.audience,
        SERVICE,
        "write"
    ));
    net.close().await
}
