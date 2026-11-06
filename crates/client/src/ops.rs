//! Shared federated-server operations client. One request frame, one response frame.
use serde::Deserialize;

use crate::{
    Error, Node, PeerId, Result, ServiceId,
    protocol::{JsonFrame, OpsOp, OpsRequest, OpsResponse, read_frame, write_frame},
};

/// Execute one operation on a node whose connection/address is prepared by the caller.
/// Application failures (`ok: false`) are returned intact; transport, envelope and
/// JSON failures use the shared client error. The owned stream is dropped on every exit.
pub async fn execute(
    node: &Node,
    peer: PeerId,
    service: ServiceId,
    request: &OpsRequest,
) -> Result<OpsResponse> {
    let mut stream = node.open_service(peer, service).await?;
    write_frame(
        &mut stream,
        &JsonFrame {
            json: serde_json::to_vec(request).map_err(Error::protocol)?,
            last: true,
            sequence: 0,
        },
    )
    .await?;
    let frame: JsonFrame = read_frame(&mut stream).await?;
    if frame.sequence != 0 || !frame.last {
        return Err(Error::Protocol("invalid ops envelope".into()));
    }
    let response = serde_json::from_slice::<OpsResponse>(&frame.json).map_err(Error::protocol);
    drop(stream);
    response
}

const MAX_PAGE_LIMIT: u32 = protocol::OPS_PAGE_LIMIT;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstanceArgs {
    instance: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeagueArgs {
    instance: String,
    league: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MetricsArgs {
    instance: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandArgs {
    instance: String,
    command: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageArgs {
    #[serde(default)]
    offset: u32,
    limit: Option<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupArgs {
    instance: String,
    backup: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBackupArgs {
    instance: String,
    label: String,
    idempotency_key: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobBackupArgs {
    instance: String,
    backup: String,
    idempotency_key: String,
}

fn parse<T: for<'de> Deserialize<'de>>(arguments: serde_json::Value) -> Result<T> {
    serde_json::from_value(arguments).map_err(Error::protocol)
}

fn page(arguments: serde_json::Value) -> Result<(u32, Option<u32>)> {
    let page: PageArgs = parse(arguments)?;
    if page
        .limit
        .is_some_and(|limit| limit == 0 || limit > MAX_PAGE_LIMIT)
    {
        return Err(Error::Protocol("invalid page limit".into()));
    }
    Ok((page.offset, page.limit))
}

/// Map strict MCP operations arguments to the shared wire operation.
pub fn tool_request(name: &str, arguments: serde_json::Value) -> Result<OpsOp> {
    if !arguments.is_object() {
        return Err(Error::Protocol("tool arguments must be an object".into()));
    }
    let instance =
        |arguments: serde_json::Value| parse::<InstanceArgs>(arguments).map(|args| args.instance);
    let backup = |arguments: serde_json::Value| parse::<BackupArgs>(arguments);
    let op = match name {
        "ops_capabilities" => {
            let _: EmptyArgs = parse(arguments)?;
            OpsOp::Capabilities {}
        }
        "ops_list_instances" => {
            let _: EmptyArgs = parse(arguments)?;
            OpsOp::ListInstances {}
        }
        "ops_status" => OpsOp::Status {
            instance: instance(arguments)?,
        },
        "ops_metrics" => OpsOp::Metrics {
            instance: parse::<MetricsArgs>(arguments)?.instance,
        },
        "ops_logs" => OpsOp::Logs {
            instance: instance(arguments)?,
        },
        "ops_command" => {
            let args: CommandArgs = parse(arguments)?;
            OpsOp::Command {
                instance: args.instance,
                command: args.command,
            }
        }
        "ops_start" => OpsOp::Start {
            instance: instance(arguments)?,
        },
        "ops_stop" => OpsOp::Stop {
            instance: instance(arguments)?,
        },
        "ops_start_league" => {
            let args: LeagueArgs = parse(arguments)?;
            OpsOp::StartLeague {
                instance: args.instance,
                league: args.league,
            }
        }
        "ops_stop_league" => {
            let args: LeagueArgs = parse(arguments)?;
            OpsOp::StopLeague {
                instance: args.instance,
                league: args.league,
            }
        }
        "ops_restart" => OpsOp::Restart {
            instance: instance(arguments)?,
        },
        "ops_kill" => OpsOp::Kill {
            instance: instance(arguments)?,
        },
        "ops_list_jobs" => {
            let (offset, limit) = page(arguments)?;
            OpsOp::ListJobs { offset, limit }
        }
        "ops_get_job" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Args {
                job: String,
            }
            OpsOp::GetJob {
                job: parse::<Args>(arguments)?.job,
            }
        }
        "ops_list_audit" => {
            let (offset, limit) = page(arguments)?;
            OpsOp::ListAudit { offset, limit }
        }
        "ops_list_backups" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Args {
                instance: String,
                #[serde(default)]
                offset: u32,
                limit: Option<u32>,
            }
            let args: Args = parse(arguments)?;
            if args
                .limit
                .is_some_and(|limit| limit == 0 || limit > MAX_PAGE_LIMIT)
            {
                return Err(Error::Protocol("invalid page limit".into()));
            }
            OpsOp::ListBackups {
                instance: args.instance,
                offset: args.offset,
                limit: args.limit,
            }
        }
        "ops_create_backup" => {
            let args: CreateBackupArgs = parse(arguments)?;
            OpsOp::CreateBackup {
                instance: args.instance,
                label: args.label,
                idempotency_key: args.idempotency_key,
            }
        }
        "ops_verify_backup" => {
            let args: JobBackupArgs = parse(arguments)?;
            OpsOp::VerifyBackup {
                instance: args.instance,
                backup: args.backup,
                idempotency_key: args.idempotency_key,
            }
        }
        "ops_restore_backup" => {
            let args: JobBackupArgs = parse(arguments)?;
            OpsOp::RestoreBackup {
                instance: args.instance,
                backup: args.backup,
                idempotency_key: args.idempotency_key,
            }
        }
        "ops_delete_backup" => {
            let args: BackupArgs = backup(arguments)?;
            OpsOp::DeleteBackup {
                instance: args.instance,
                backup: args.backup,
            }
        }
        _ => {
            return Err(Error::NotFound);
        }
    };
    Ok(op)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tool_request_rejects_invalid_arguments_and_unknown_tools() {
        for (tool, arguments) in [
            ("ops_capabilities", json!({"extra": true})),
            ("ops_start", json!({})),
            ("ops_start", json!({"instance": 1})),
            ("ops_start", json!({"instance": "a", "extra": true})),
            ("ops_status", json!(["a"])),
            ("ops_status", json!(null)),
            ("ops_list_jobs", json!({"offset": -1})),
            ("ops_list_jobs", json!({"limit": 0})),
            (
                "ops_list_audit",
                json!({"limit": protocol::OPS_PAGE_LIMIT + 1}),
            ),
            ("ops_list_backups", json!({"instance": "a", "limit": 0})),
            (
                "ops_list_backups",
                json!({"instance": "a", "limit": protocol::OPS_PAGE_LIMIT + 1}),
            ),
            ("unknown", json!({})),
        ] {
            assert!(
                tool_request(tool, arguments.clone()).is_err(),
                "{tool}: {arguments}"
            );
        }
    }
}
