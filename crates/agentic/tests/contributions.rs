mod support;

use agentic::{Error, Result, contributions};
use protocol::agentic::*;
use serde_json::json;
use support::*;

#[tokio::test]
async fn signed_report_keeps_attribution_across_archival_and_owner_resolution() -> Result<()> {
    let net = Net::start("reports", 1, 2, Default::default()).await?;
    let owner = net.client(0, 0)?;
    let caller = net.client(1, 0)?;
    let executor = net.client(2, 0)?;
    let peer = net.peer(2);
    owner
        .apply(Action::RegisterTool {
            tool: tool("echo", "local", [peer.clone()].into(), &net.peer(0)),
        })
        .await?;
    owner
        .apply(Action::Grant {
            grant: grant("budget", &net.peer(1), "echo", 4),
        })
        .await?;
    let mut expires = 0;
    let mut live_completion = None;
    for key in ["ok", "fail", "unknown"] {
        let mut action = submit(key, "budget", "echo");
        if let Action::Submit { ttl_ms, .. } = &mut action {
            *ttl_ms = 4000;
        }
        caller.apply(action).await?;
        let task = task_id(&net.peer(1), key);
        executor
            .apply(Action::Claim {
                task: task.clone(),
                lease_ms: 4000,
            })
            .await?;
        executor
            .apply(Action::Start {
                task: task.clone(),
                attempt: 1,
            })
            .await?;
        if key == "unknown" {
            executor
                .apply(Action::Uncertain {
                    task: task.clone(),
                    attempt: 1,
                    reason: "sensitive".into(),
                })
                .await?;
            let response = caller.call("contributions", json!({})).await?;
            let counts = &response["report"]["executors"][&peer];
            assert_eq!(counts["succeeded"], 1);
            assert_eq!(counts["failed"], 1);
            assert_eq!(counts["success_basis_points"], 5000);
            assert_eq!(counts["uncertain"], 1);
            assert!(!response.to_string().contains("sensitive"));
            assert!(caller.completion(&task).await.is_err());
            expires = snapshot(&owner).await?.domain.agentic.tasks[&task].expires_ms;
            owner
                .apply(Action::Resolve {
                    task,
                    outcome: Resolution::Record {
                        receipt: Receipt {
                            output_json: "{}".into(),
                            is_error: false,
                        },
                    },
                })
                .await?;
        } else {
            executor
                .apply(Action::Complete {
                    task: task.clone(),
                    attempt: 1,
                    receipt: Receipt {
                        output_json: r#"{"data":"sensitive"}"#.into(),
                        is_error: key == "fail",
                    },
                })
                .await?;
            let evidence = caller.completion(&task).await?;
            assert_eq!(evidence.executor, peer);
            assert_eq!(evidence.owner, net.peer(0));
            assert_eq!(evidence.attempt, 1);
            assert_eq!(evidence.succeeded, key == "ok");
            if evidence.succeeded {
                live_completion = Some(evidence);
            }
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(
        expires.saturating_sub(journal::journal::now_ms()?) + 1,
    ))
    .await;
    owner.apply(Action::Tick).await?;
    assert_eq!(
        snapshot(&owner).await?.domain.agentic.archived_tasks.len(),
        3
    );
    let mut result = caller.call("contributions", json!({})).await?;
    assert_eq!(result["report"]["owner_recorded"]["succeeded"], 1);
    let counts = &result["report"]["executors"][&peer];
    assert_eq!(counts["succeeded_units"], "1");
    assert_eq!(counts["failed_units"], "1");
    assert_eq!(counts["uncertain"], 0);
    assert_eq!(
        result["report"]["executors"]
            .as_object()
            .map(|map| map.len()),
        Some(1)
    );
    let pin = net.manifest.application_pin()?;
    let live = live_completion.ok_or(Error::Denied)?;
    let mut signed = caller.call("completion", json!({"task":live.task})).await?;
    assert!(!signed.to_string().contains("sensitive"));
    let nonce = signed["report"]["challenge"]
        .as_str()
        .ok_or(Error::Denied)?
        .to_owned();
    let verify = |value: &serde_json::Value, id: &TaskId| {
        contributions::verify_completion(value, &net.peer(0), &pin, &nonce, id)
    };
    let archived = verify(&signed, &live.task)?;
    assert_eq!(archived.task_digest, live.task_digest);
    assert_eq!(archived.receipt_digest, live.receipt_digest);
    assert!(archived.revision > live.revision);
    assert!(verify(&signed, &task_id(&net.peer(1), "fail")).is_err());
    assert!(
        contributions::verify_completion(&signed, &net.peer(0), &pin, &live.challenge, &live.task)
            .is_err()
    );
    assert!(
        caller
            .completion(&task_id(&net.peer(1), "unknown"))
            .await
            .is_err()
    );
    signed["report"]["units"] = json!(200);
    assert!(verify(&signed, &live.task).is_err());
    let challenge = result["report"]["challenge"]
        .as_str()
        .ok_or(Error::Denied)?
        .to_owned();
    contributions::verify(&result, &net.peer(0), &pin, &challenge)?;
    assert!(contributions::verify(&result, &net.peer(0), &pin, "different").is_err());
    assert!(contributions::verify(&result, &peer, &pin, &challenge).is_err());
    result["report"]["executors"][&peer]["succeeded"] = json!(777);
    assert!(contributions::verify(&result, &net.peer(0), &pin, &challenge).is_err());
    net.close().await
}
