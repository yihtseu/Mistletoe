use federation::{
    Error, Identity, Namespace, NodeConfig, Result,
    routing::{Delivery, MAX_ADDRESSES, PROTOCOL, Payload, Router},
    workers::{PortableTask, operation_id},
};
use journal::journal::now_ms;
use node::Node;
use protocol::{
    agentic::{CapabilityId, Lease, TaskId, ToolId},
    digest,
};
use std::time::Duration;

async fn gateway(key: &Identity, name: &str) -> Result<Node> {
    let mut config = NodeConfig::new(Namespace::new(name, 1)?);
    config.listen = vec!["/ip4/127.0.0.1/tcp/0".parse().map_err(Error::protocol)?];
    Node::start(key.clone(), config).await
}

#[tokio::test]
async fn across_namespaces_partition_retry_evidence_and_revocation() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(45), exchange())
        .await
        .map_err(|_| Error::Timeout)?
}

async fn exchange() -> Result<()> {
    let a = Identity::generate();
    let b = Identity::generate();
    let source = digest(b"domain a");
    let target = digest(b"domain b");
    let client = gateway(&a, "alpha").await?;
    let offline = gateway(&b, "beta").await?;
    let mut sender = Router::new(source.clone(), a.clone())?;
    let mut receiver = Router::new(target.clone(), b.clone())?;
    let until = now_ms()? + 120_000;
    sender.pin(target.clone(), b.public_key(), until)?;
    receiver.pin(source.clone(), a.public_key(), until)?;
    assert!(matches!(
        sender.cache(&target, client.addresses()),
        Err(Error::Denied)
    ));
    assert!(matches!(
        sender.cache(
            &target,
            vec![offline.addresses()[0].clone(); MAX_ADDRESSES + 1]
        ),
        Err(Error::Capacity)
    ));
    sender.cache(&target, offline.addresses())?;
    offline.shutdown().await?;

    let task = TaskId(digest(b"sample"));
    let authority = digest(b"authority");
    let operation = operation_id(&source, &authority, &task);
    let request = Payload::Task(Box::new(PortableTask {
        source: source.clone(),
        target: target.clone(),
        operation: operation.clone(),
        authority,
        task,
        capability: CapabilityId("scope".into()),
        tool: ToolId("run".into()),
        service: "mcp".into(),
        name: "verify".into(),
        arguments_json: "{}".into(),
        generation: 1,
        units: 1,
        lease: Lease {
            executor: b.peer_id().to_string(),
            attempt: 1,
            expires_ms: until,
        },
    }));
    assert!(
        sender
            .send(&client, &target, request.clone())
            .await
            .is_err()
    );

    let server = gateway(&b, "beta").await?;
    let mut incoming = server.accept_protocol(PROTOCOL)?;
    sender.cache(&target, server.addresses())?;
    let mut commits = 0;
    for expected in [Delivery::Accepted, Delivery::Duplicate] {
        let (sent, received) =
            tokio::join!(sender.send(&client, &target, request.clone()), async {
                let (peer, stream) = incoming.next().await.ok_or(Error::Stopped)?;
                receiver
                    .receive(peer, stream, |domain, payload| {
                        assert_eq!(domain, source);
                        assert!(
                            matches!(payload, Payload::Task(task) if task.operation == operation)
                        );
                        commits += 1;
                        Ok(())
                    })
                    .await
            });
        assert_eq!(sent?, expected);
        assert_eq!(received?, expected);
    }
    assert_eq!(commits, 1);

    let mut replies = client.accept_protocol(PROTOCOL)?;
    let evidence = Payload::Evidence {
        operation: operation.clone(),
        digest: digest(b"proof"),
    };
    let (sent, received) = tokio::join!(receiver.send(&server, &source, evidence), async {
        let (peer, stream) = replies.next().await.ok_or(Error::Stopped)?;
        sender
            .receive(peer, stream, |domain, payload| {
                assert_eq!(domain, target);
                assert!(
                    matches!(payload, Payload::Evidence { operation: id, .. } if *id == operation)
                );
                Ok(())
            })
            .await
    });
    assert_eq!(sent?, Delivery::Accepted);
    assert_eq!(received?, Delivery::Accepted);

    receiver.revoke(&source);
    let (sent, received) = tokio::join!(sender.send(&client, &target, request), async {
        let (peer, stream) = incoming.next().await.ok_or(Error::Stopped)?;
        receiver
            .receive(peer, stream, |_, _| {
                commits += 1;
                Ok(())
            })
            .await
    });
    assert!(matches!(received, Err(Error::Denied)));
    assert!(sent.is_err());
    assert_eq!(commits, 1);
    server.shutdown().await?;
    client.shutdown().await
}
