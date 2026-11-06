//! File access and push registration for application services.
use crate::{Error, Node, PeerId, Result};

pub async fn push(
    node: &Node,
    peer: PeerId,
    request: &protocol::ApplicationPushRequest,
) -> Result<protocol::ApplicationPushResponse> {
    let service = node
        .list_services(peer)
        .await?
        .into_iter()
        .find(|r| r.protocol == node.namespace().notifications_protocol())
        .ok_or(Error::NotFound)?
        .id
        .parse()
        .map_err(|_| Error::Denied)?;
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let mut stream = node.open_service(peer, service).await?;
        protocol::write_frame(
            &mut stream,
            &protocol::JsonFrame {
                json: serde_json::to_vec(request).map_err(|e| Error::Protocol(e.to_string()))?,
                sequence: 0,
                last: true,
            },
        )
        .await?;
        let frame: protocol::JsonFrame = protocol::read_frame(&mut stream).await?;
        if frame.sequence != 0 || !frame.last {
            return Err(Error::Denied);
        }
        serde_json::from_slice(&frame.json).map_err(|e| Error::Protocol(e.to_string()))
    })
    .await
    .map_err(|_| Error::Protocol("push registration timed out".into()))?
}

/// Read only the content-addressed store from a presented snapshot. UI number conversion in
/// unrelated fields cannot alter a block's CID or prevent reading already verified file bytes.
pub fn cached_file(snapshot: &serde_json::Value, cid: &str) -> Result<Vec<u8>> {
    let files: events::files::FileStore =
        serde_json::from_value(snapshot.get("files").cloned().ok_or(Error::Denied)?)
            .map_err(Error::protocol)?;
    files.read(&cid.parse()?)
}
