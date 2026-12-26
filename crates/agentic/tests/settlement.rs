mod support;

use agentic::{
    Error, Result,
    settlement::{self, Book, SettlementConfig, completion_permit},
};
use journal::journal::now_ms;
use protocol::agentic::{Action, Receipt, task_id};
use state::credits::{Action as Credit, Status};
use std::{future::pending, time::Duration};
use support::{Net, grant, submit, tool};

#[tokio::test]
async fn approved_receipt_is_paid_once_after_service_restart() -> Result<()> {
    let net = Net::start("metered", 1, 2, Default::default()).await?;
    let owner = net.client(0, 0)?;
    let worker = net.client(1, 0)?;
    let meter = net.client(2, 0)?;
    owner
        .apply(Action::RegisterTool {
            tool: tool("review", "local", [net.peer(1)].into(), &net.peer(0)),
        })
        .await?;
    owner
        .apply(Action::Grant {
            grant: grant("permission", &net.peer(1), "review", 3),
        })
        .await?;
    let journal = net.directory.path().join("credits.json");
    let open = || Book::open(&journal, net.manifest.clone(), &net.keys[0]);
    let mut book = open()?;
    book.submit(
        &net.keys[0],
        Credit::Initialize {
            balances: [(net.peer(0), 100)].into(),
        },
    )?;
    let mut sessions = Vec::new();
    for (name, payee) in [("done", 1), ("failed", 1), ("wrong-payee", 2)] {
        let permit = completion_permit(
            &net.manifest,
            task_id(&net.peer(1), name).0,
            net.peer(payee),
            net.peer(2),
            10,
            now_ms()? + 120_000,
        )?;
        sessions.push(permit.id(&book.state().core.identity, &net.peer(0))?);
        book.submit(&net.keys[0], Credit::Reserve { permit })?;
    }
    drop(book);
    let config = SettlementConfig {
        bridge: meter.config.clone(),
        journal: journal.clone(),
        sessions: sessions[..2].to_vec(),
        poll_ms: 500,
    };
    settlement::run(config.clone(), true, pending()).await?;
    assert_eq!(open()?.state().revision, 4);

    for name in ["done", "failed", "wrong-payee"] {
        let task = task_id(&net.peer(1), name);
        worker.apply(submit(name, "permission", "review")).await?;
        worker
            .apply(Action::Claim {
                task: task.clone(),
                lease_ms: 30_000,
            })
            .await?;
        worker
            .apply(Action::Start {
                task: task.clone(),
                attempt: 1,
            })
            .await?;
        worker
            .apply(Action::Complete {
                task,
                attempt: 1,
                receipt: Receipt {
                    output_json: "{}".into(),
                    is_error: name == "failed",
                },
            })
            .await?;
    }
    let mut other = config.clone();
    other.sessions = vec![sessions[2].clone()];
    assert!(settlement::run(other, true, pending()).await.is_err());
    assert_eq!(open()?.state().revision, 4);
    settlement::run(config.clone(), true, pending()).await?;
    assert_eq!(open()?.state().revision, 5);
    settlement::run(
        config,
        false,
        tokio::time::sleep(Duration::from_millis(600)),
    )
    .await?;
    let book = open()?;
    assert_eq!(book.state().revision, 5);
    let ledger = &book.state().domain;
    let paid = ledger.session(&sessions[0]).ok_or(Error::NotFound)?;
    assert_eq!(paid.status, Status::Closed);
    assert_eq!(paid.paid, 10);
    assert_eq!(ledger.balance(&net.peer(1)), 10);
    assert_eq!(ledger.balance(&net.peer(2)), 0);
    assert_eq!(ledger.balance(&net.peer(0)), 70);
    for id in &sessions[1..] {
        assert_eq!(ledger.session(id).ok_or(Error::NotFound)?.reserved(), 10);
    }
    drop(book);
    net.close().await
}
