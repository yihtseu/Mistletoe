use crate::{Error, MAX_WIRE_BYTES, Result};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

pub fn request(method: &str, mut params: Value) -> Value {
    params["_meta"] = protocol::mcp_metadata("agentic-node", env!("CARGO_PKG_VERSION"));
    json!({"jsonrpc":"2.0","id":uuid::Uuid::new_v4().to_string(),"method":method,"params":params})
}
pub fn success(id: Value, result: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":result})
}
pub fn failure(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}
pub fn version_error(request: &Value) -> Option<Value> {
    let requested = request["params"]["_meta"][protocol::MCP_VERSION_META].as_str();
    if requested == Some(protocol::MCP_PROTOCOL_VERSION) {
        return None;
    }
    let mut error = failure(
        request.get("id").cloned().unwrap_or(Value::Null),
        -32022,
        "unsupported protocol version",
    );
    error["error"]["data"] =
        json!({"supported":[protocol::MCP_PROTOCOL_VERSION],"requested":requested});
    Some(error)
}
pub fn tool_result(value: Value) -> Value {
    json!({"content":[],"structuredContent":value,"isError":false})
}
pub fn discover() -> Value {
    json!({"resultType":"complete","supportedVersions":[protocol::MCP_PROTOCOL_VERSION],"capabilities":{"tools":{}},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"agentic-node","version":env!("CARGO_PKG_VERSION")}}})
}
pub fn tool(name: &str, description: &str, input_schema: Value) -> Value {
    json!({"name":name,"description":description,"inputSchema":input_schema})
}
pub fn method(request: &Value) -> Result<&str> {
    protocol::validate_mcp_metadata(request)?;
    if !request
        .get("id")
        .is_some_and(|id| id.is_string() || id.is_i64() || id.is_u64())
    {
        return Err(Error::Denied);
    }
    request
        .get("method")
        .and_then(Value::as_str)
        .ok_or(Error::Denied)
}
pub fn call(request: &Value) -> Result<(&str, Value)> {
    let name = request["params"]["name"].as_str().ok_or(Error::Denied)?;
    let arguments = request["params"]
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !arguments.is_object() {
        return Err(Error::Denied);
    }
    Ok((name, arguments))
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
        .and_then(|s| s.split(';').next())
        .unwrap_or("")
        .trim()
        .to_owned();
    if content_type != "application/json" && content_type != "text/event-stream" {
        return Err(Error::protocol("MCP response content type"));
    }
    let events = content_type == "text/event-stream";
    let mut bytes = Vec::new();
    let mut total = 0usize;
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(Error::protocol)? {
        total = total.saturating_add(chunk.len());
        if total > MAX_WIRE_BYTES {
            return Err(Error::Capacity);
        }
        bytes.extend_from_slice(&chunk);
        if events {
            while let Some(end) = bytes.iter().position(|byte| *byte == b'\n') {
                let line: Vec<_> = bytes.drain(..=end).collect();
                let line = std::str::from_utf8(&line)
                    .map_err(Error::protocol)?
                    .trim_end_matches(['\r', '\n']);
                if line.is_empty() {
                    if !data.is_empty() {
                        let body: Value = serde_json::from_slice(&data).map_err(Error::protocol)?;
                        data.clear();
                        if body.get("id").is_some() {
                            return rpc_result(body, id);
                        }
                        if body["jsonrpc"] != "2.0" || !body["method"].is_string() {
                            return Err(Error::Denied);
                        }
                    }
                } else if let Some(value) = line.strip_prefix("data:") {
                    if !data.is_empty() {
                        data.push(b'\n');
                    }
                    data.extend_from_slice(value.strip_prefix(' ').unwrap_or(value).as_bytes());
                }
            }
        }
    }
    if events {
        if !bytes.is_empty() {
            let tail = std::str::from_utf8(&bytes).map_err(Error::protocol)?;
            if let Some(value) = tail.strip_prefix("data:") {
                if !data.is_empty() {
                    data.push(b'\n');
                }
                data.extend_from_slice(value.strip_prefix(' ').unwrap_or(value).as_bytes());
            }
        }
        if !data.is_empty() {
            return rpc_result(serde_json::from_slice(&data).map_err(Error::protocol)?, id);
        }
        return Err(Error::protocol(
            "MCP event stream ended before its response",
        ));
    }
    let body: Value = serde_json::from_slice(&bytes).map_err(Error::protocol)?;
    rpc_result(body, id)
}
fn rpc_result(body: Value, id: &Value) -> Result<Value> {
    if body["jsonrpc"] != "2.0" || &body["id"] != id {
        return Err(Error::Denied);
    }
    if let Some(error) = body.get("error") {
        return Err(Error::protocol(error));
    }
    body.get("result").cloned().ok_or(Error::Denied)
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
