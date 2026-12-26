//! Shared MCP application tool mapping. Identity history is supplied by the relay,
//! independently of the caller's signed tool arguments.
use crate::{
    Error, Result,
    journal::{Request, SignedCommand, TrustHistory},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCommand {
    #[serde(with = "protocol::base64_pad")]
    payload: Vec<u8>,
    #[serde(with = "protocol::base64_pad")]
    public_key: Vec<u8>,
    #[serde(with = "protocol::base64_pad")]
    signature: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    command: ToolCommand,
}

/// Strict tool-to-journal mapping; submit requires the independently obtained history.
pub fn tool_request(
    tool: &str,
    arguments: Value,
    history: Option<TrustHistory>,
) -> Result<Request> {
    match tool {
        "application_snapshot" if arguments == serde_json::json!({}) => Ok(Request::Snapshot),
        "application_submit" => Ok(Request::Execute {
            command: submit_command(arguments)?,
            history: history.ok_or_else(|| Error::protocol("submit requires identity history"))?,
        }),
        _ => Err(Error::protocol(
            "unknown application tool or invalid arguments",
        )),
    }
}

/// Rebuild the exact signed tool call from a journal request. Snapshot uses `{}`.
/// The journal's byte-array encoding and signed history remain unchanged.
pub fn request_tool(request: &Request) -> Result<(&'static str, Value)> {
    match request {
        Request::Snapshot => Ok(("application_snapshot", serde_json::json!({}))),
        Request::Execute { command, .. } => Ok(("application_submit", submit_arguments(command)?)),
        Request::Genesis => Err(Error::Denied),
    }
}

/// Decode only the signed command when the authority supplies its own delta.
pub fn submit_command(arguments: Value) -> Result<SignedCommand> {
    let Submit { command } = serde_json::from_value(arguments).map_err(Error::protocol)?;
    Ok(SignedCommand {
        payload: command.payload,
        public_key: command.public_key,
        signature: command.signature,
    })
}
pub fn submit_arguments(command: &SignedCommand) -> Result<Value> {
    serde_json::to_value(Submit {
        command: ToolCommand {
            payload: command.payload.clone(),
            public_key: command.public_key.clone(),
            signature: command.signature.clone(),
        },
    })
    .map_err(Error::protocol)
}
