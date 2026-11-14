//! Transport-bound wire handling; message framing lives in `protocol` and `mcp`.
use crate::{Error, MAX_WIRE_BYTES, Result};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

fn upstream(error: mcp::Error) -> Error {
    match error {
        mcp::Error::TooLarge => Error::Capacity,
        mcp::Error::Forbidden => Error::Denied,
        other => Error::protocol(other),
    }
}

pub async fn response(mut response: reqwest::Response, id: &Value) -> Result<Value> {
    if !response.status().is_success() {
        return Err(Error::protocol(format!(
            "MCP HTTP status {}",
            response.status()
        )));
    }
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|s| s.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let mut body = mcp::ResponseBody::new(&content_type, MAX_WIRE_BYTES, id).map_err(upstream)?;
    while let Some(chunk) = response.chunk().await.map_err(Error::protocol)? {
        if let Some(result) = body.feed(&chunk).map_err(upstream)? {
            return Ok(result);
        }
    }
    body.finish().map_err(upstream)
}

pub async fn line(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return if bytes.is_empty() {
                Ok(None)
            } else {
                Err(Error::protocol("incomplete JSON line"))
            };
        }
        let end = chunk.iter().position(|b| *b == b'\n');
        let used = end.map_or(chunk.len(), |i| i + 1);
        if bytes.len().saturating_add(used) > crate::MAX_REQUEST_BYTES {
            return Err(Error::Capacity);
        }
        bytes.extend_from_slice(&chunk[..used]);
        reader.consume(used);
        if end.is_some() {
            return Ok(Some(bytes));
        }
    }
}
