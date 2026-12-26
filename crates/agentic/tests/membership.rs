mod support;
use agentic::{Error, Result};
use support::Net;

#[tokio::test]
async fn lookup_is_scoped_to_the_pinned_identity_head() -> Result<()> {
    let net = Net::start("lookup", 1, 1, Default::default()).await?;
    let caller = net.client(1, 0)?;
    let mut head = net.manifest.trust()?.checkpoint().clone();
    assert_eq!(
        caller.member_at(&net.peer(1), &head).await?,
        Some(net.peer(1))
    );
    let unknown = identity::Identity::generate().peer_id().to_string();
    assert_eq!(caller.member_at(&unknown, &head).await?, None);
    head.sequence -= 1;
    assert!(matches!(
        caller.member_at(&net.peer(1), &head).await,
        Err(Error::Conflict)
    ));
    net.close().await
}
