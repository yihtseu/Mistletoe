//! Run a local signed contribution ledger. See docs/settlement.md.
use agentic::{
    Error, Result,
    config::{self, Manifest},
    settlement::{Book, completion_permit},
};
use clap::{Parser, Subcommand};
use federation::Identity;
#[cfg(test)]
use journal::journal::now_ms;
use serde_json::{Value, json};
use state::credits::{Action, Permit};
use std::path::PathBuf;

#[derive(Parser)]
struct Operator {
    /// Current reviewed public manifest, including signed identity updates.
    #[arg(long)]
    manifest: PathBuf,
    /// This operator's local device key.
    #[arg(long)]
    key: PathBuf,
    /// Dedicated credits journal. Omit for offline metering.
    #[arg(long)]
    journal: Option<PathBuf>,
    #[command(subcommand)]
    operation: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Allocate internal units once, using a JSON map from member ID to units.
    Init { balances: PathBuf },
    /// Reserve a fixed budget as the payer.
    Reserve { permit: PathBuf },
    /// Opt in to one automatic task payment. Use a fixed deadline for retries.
    ReserveTask {
        task: String,
        payee: String,
        meter: String,
        units: u64,
        expires_ms: u64,
    },
    /// Sign actual usage on the designated metering device.
    Meter {
        payer: String,
        permit: PathBuf,
        attempts: PathBuf,
        output: PathBuf,
    },
    /// Submit a meter-signed batch as an authorized relay.
    Settle { batch: PathBuf },
    /// Release unused budget after expiry.
    Expire { session: String },
    /// Inspect balances and the amount still reserved.
    Status { session: String },
}

fn run(args: Operator) -> Result<Value> {
    let manifest: Manifest = config::read_json(&args.manifest)?;
    let trust = manifest.trust()?;
    let mut binding = manifest.binding();
    binding.namespace = "contributions".into();
    let key = Identity::load(&args.key)?;
    let actor = key.peer_id().to_string();
    let member = trust.member_for_device(&actor).ok_or(Error::Denied)?;
    if let Operation::Meter {
        payer,
        permit,
        attempts,
        output,
    } = args.operation
    {
        let permit: Permit = config::read_json(&permit)?;
        if actor != permit.meter || !trust.members().contains_key(&payer) {
            return Err(Error::Denied);
        }
        let batch = permit.sign_batch(&binding, &payer, &key, config::read_json(&attempts)?)?;
        config::create_json(&output, &batch)?;
        return Ok(json!({"session":permit.id(&binding, &payer)?, "batch":output}));
    }

    let path = args
        .journal
        .ok_or_else(|| Error::protocol("supply --journal PATH"))?;
    let mut ledger = Book::open(&path, manifest.clone(), &key)?;
    let (action, session) = match args.operation {
        Operation::Init { balances } => (
            Some(Action::Initialize {
                balances: config::read_json(&balances)?,
            }),
            None,
        ),
        Operation::Reserve { permit } => {
            let permit: Permit = config::read_json(&permit)?;
            let id = permit.id(&binding, member)?;
            (Some(Action::Reserve { permit }), Some(id))
        }
        Operation::ReserveTask {
            task,
            payee,
            meter,
            units,
            expires_ms,
        } => {
            let permit = completion_permit(&manifest, task, payee, meter, units, expires_ms)?;
            let id = permit.id(&binding, member)?;
            (Some(Action::Reserve { permit }), Some(id))
        }
        Operation::Settle { batch } => {
            // A relay must never sign a different kind of action from the input file.
            let Action::Settle { session, batch } = config::read_json(&batch)? else {
                return Err(Error::Denied);
            };
            (
                Some(Action::Settle {
                    session: session.clone(),
                    batch,
                }),
                Some(session),
            )
        }
        Operation::Expire { session } => (
            Some(Action::Expire {
                session: session.clone(),
            }),
            Some(session),
        ),
        Operation::Status { session } => (None, Some(session)),
        Operation::Meter { .. } => unreachable!(),
    };
    if let Some(action) = action {
        ledger.submit(&key, action)?;
    }
    let state = ledger.state();
    let book = &state.domain;
    let mut report = json!({"revision":state.revision, "supply":book.supply(), "actor_member":member, "available":book.balance(member)});
    if let Some(id) = session {
        let entry = book.session(&id).ok_or(Error::NotFound)?;
        report["session"] = json!({
            "id":id, "status":entry.status, "paid":entry.paid, "reserved":entry.reserved(),
            "payer":entry.payer, "payer_available":book.balance(&entry.payer),
            "payee":entry.permit.payee, "payee_available":book.balance(&entry.permit.payee),
        });
    }
    Ok(report)
}

fn main() -> Result<()> {
    println!("{}", run(Operator::parse())?);
    Ok(())
}

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;

#[cfg(test)]
mod tests {
    use super::*;
    use federation::{GenesisBuilder, Namespace};
    use protocol::{TrustAction, digest};

    #[test]
    fn signed_settlement_reopens_refunds_and_resists_replay() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = |s: &str| temp.path().join(s);
        let owner = Identity::generate();
        let meter = Identity::generate();
        owner.save_new(path("admin.key"))?;
        meter.save_new(path("meter.key"))?;
        let payer = owner.peer_id().to_string();
        let payee = meter.peer_id().to_string();
        let (genesis, genesis_pin) = GenesisBuilder::new(Namespace::new("credits", 1)?, 1)
            .founder(owner.peer_id(), "lab", owner.public_key())
            .build()?;
        let mut manifest = Manifest {
            genesis,
            genesis_pin,
            audience: payer.clone(),
            group: "lab".into(),
            voters: vec![format!("/ip4/127.0.0.1/tcp/4101/p2p/{payer}")],
            records: vec![],
        };
        support::append(
            &mut manifest,
            &owner,
            None,
            TrustAction::RegisterService {
                service: agentic::SERVICE.into(),
                audience: payer.clone(),
                club: "lab".into(),
            },
        )?;
        support::append(
            &mut manifest,
            &owner,
            None,
            TrustAction::GrantPermission {
                id: "operator".into(),
                member: payer.clone(),
                service: agentic::SERVICE.into(),
                permission: "admin".into(),
            },
        )?;
        support::append(
            &mut manifest,
            &owner,
            Some(&meter),
            TrustAction::ConfirmMember {
                member: payee.clone(),
                device: Some(payee.clone()),
                club: "lab".into(),
                evidence: "manual".into(),
                verifier: None,
            },
        )?;
        config::create_json(&path("manifest.json"), &manifest)?;
        config::create_json(&path("balances.json"), &json!({(payer.clone()):100}))?;
        let submit = |key: &str, operation: Operation| {
            run(Operator {
                manifest: path("manifest.json"),
                key: path(key),
                journal: (!matches!(operation, Operation::Meter { .. }))
                    .then(|| path("ledger.json")),
                operation,
            })
        };
        let initialize = || Operation::Init {
            balances: path("balances.json"),
        };
        assert!(submit("meter.key", initialize()).is_err());
        submit("admin.key", initialize())?;
        let permit = Permit {
            nonce: "session-1".into(),
            payee: payee.clone(),
            meter: payee,
            tasks: ["review".into()].into(),
            budget: 60,
            expires_ms: now_ms()? + 60_000,
            per_token: 2,
            per_attempt: 3,
            per_completion: 5,
        };
        config::create_json(&path("permit.json"), &permit)?;
        let reserve = || {
            submit(
                "admin.key",
                Operation::Reserve {
                    permit: path("permit.json"),
                },
            )
        };
        reserve()?;
        let held = reserve()?;
        assert_eq!(held["session"]["reserved"], 60);
        assert_eq!(held["session"]["payer_available"], 40);
        let attempts = json!([{"task":"review","number":1,"usage":{"prompt_tokens":2,"completion_tokens":1,"total_tokens":3},"result_digest":digest(b"report")}]);
        config::create_json(&path("usage.json"), &attempts)?;
        let measure = || Operation::Meter {
            payer: payer.clone(),
            permit: path("permit.json"),
            attempts: path("usage.json"),
            output: path("batch.json"),
        };
        assert!(submit("admin.key", measure()).is_err());
        let signed = submit("meter.key", measure())?;
        assert_eq!(signed["session"], held["session"]["id"]);
        let settle = |name: &str| submit("admin.key", Operation::Settle { batch: path(name) });
        let mut forged: Value = config::read_json(&path("batch.json"))?;
        forged["batch"]["value"][0]["result_digest"] = json!(digest(b"edited"));
        config::create_json(&path("forged.json"), &forged)?;
        assert!(settle("forged.json").is_err());
        let paid = settle("batch.json")?;
        assert_eq!(paid["session"]["paid"], 14);
        assert_eq!(paid["session"]["payer_available"], 86);
        assert_eq!(paid["session"]["payee_available"], 14);
        assert_eq!(paid["session"]["reserved"], 0);
        assert_eq!(paid["session"]["status"], "Closed");
        assert_eq!(paid["session"], settle("batch.json")?["session"]);
        let id = signed["session"].as_str().ok_or(Error::Denied)?.to_string();
        let status = submit("admin.key", Operation::Status { session: id })?;
        assert_eq!(status["session"], paid["session"]);
        assert_eq!(status["supply"], 100);
        Ok(())
    }
}
