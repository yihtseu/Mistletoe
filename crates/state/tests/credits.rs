use identity::Identity;
use protocol::{LlmUsage, TrustBusinessBinding, digest};
use state::{Context, CoreView, Domain, Result, credits::*, governance::Member};
use std::collections::{BTreeMap, BTreeSet};

struct Federation {
    binding: TrustBusinessBinding,
    admins: BTreeSet<String>,
    members: BTreeMap<String, Member>,
    state: Ledger,
    meter: Identity,
    now: u64,
}

impl Federation {
    fn new(name: &str, initial: u64) -> Result<Self> {
        let meter = Identity::generate();
        let mut f = Self {
            binding: TrustBusinessBinding {
                genesis: digest(name.as_bytes()),
                namespace: name.into(),
                audience: "server".into(),
                service: "credits".into(),
                club: "lab".into(),
            },
            admins: BTreeSet::from(["admin".into()]),
            members: [
                "payer".to_string(),
                "worker".into(),
                meter.peer_id().to_string(),
            ]
            .into_iter()
            .map(|device| {
                (
                    device.clone(),
                    Member {
                        club: "lab".into(),
                        device,
                        additional_devices: BTreeSet::new(),
                        roles: BTreeSet::new(),
                    },
                )
            })
            .collect(),
            state: Ledger::default(),
            meter,
            now: 1,
        };
        f.apply(
            "admin",
            Action::Initialize {
                balances: BTreeMap::from([("payer".into(), initial)]),
            },
        )?;
        Ok(f)
    }

    fn apply(&mut self, actor: &str, action: Action) -> Result<()> {
        let before = self.state.clone();
        let r = Credits::transition(
            &mut self.state,
            &Context {
                core: CoreView {
                    binding: &self.binding,
                    admins: &self.admins,
                    members: &self.members,
                },
                actor,
                now_ms: self.now,
                approved: false,
                revision: 0,
            },
            action,
        );
        if r.is_err() {
            assert_eq!(before, self.state);
        }
        r
    }

    fn reserve(&mut self) -> Result<(Permit, String)> {
        let p = Permit {
            nonce: "request".into(),
            payee: "worker".into(),
            meter: self.meter.peer_id().to_string(),
            tasks: BTreeSet::from(["review".into(), "proof".into()]),
            budget: 60,
            expires_ms: 100,
            per_token: 2,
            per_attempt: 3,
            per_completion: 5,
        };
        let id = p.id(&self.binding, "payer")?;
        self.apply("payer", Action::Reserve { permit: p.clone() })?;
        Ok((p, id))
    }
    fn batch(&self, p: &Permit, items: Vec<Attempt>) -> Result<Action> {
        p.sign_batch(&self.binding, "payer", &self.meter, items)
    }
}

fn attempt(task: &str, number: u16, result: Option<&str>) -> Attempt {
    Attempt {
        task: task.into(),
        number,
        usage: LlmUsage {
            prompt_tokens: 2,
            completion_tokens: 1,
            total_tokens: 3,
        },
        result_digest: result.map(|x| digest(x.as_bytes())),
    }
}

#[test]
fn signed_batch_retries_refunds_and_negative_verdicts() -> Result<()> {
    let mut f = Federation::new("alpha", 100)?;
    let (p, id) = f.reserve()?;
    f.reserve()?;
    assert_eq!(f.state.balance("payer"), 40);
    let mut concurrent = p.clone();
    concurrent.nonce = "second".into();
    assert!(
        f.apply("payer", Action::Reserve { permit: concurrent })
            .is_err()
    );
    let first = attempt("review", 1, None);
    let batch = f.batch(&p, vec![first.clone()])?;
    f.apply("worker", batch.clone())?;
    f.apply("worker", batch)?;
    let held = f.state.session(&id).unwrap().reserved();
    assert_eq!(held, 51);
    assert_eq!(
        f.state.balance("worker") + f.state.balance("payer") + held,
        f.state.supply()
    );
    let batch = f.batch(
        &p,
        vec![
            first,
            attempt("review", 2, Some("reject")),
            attempt("proof", 1, Some("approve")),
        ],
    )?;
    f.apply("worker", batch.clone())?;
    f.state = serde_json::from_slice(&serde_json::to_vec(&f.state).unwrap()).unwrap();
    f.apply("worker", batch)?;
    let session = f.state.session(&id).unwrap();
    assert_eq!(session.status, Status::Closed);
    assert_eq!(session.reserved(), 0);
    assert_eq!(session.paid, 37);
    assert_eq!(f.state.balance("payer"), 63);
    assert_eq!(f.state.balance("worker"), 37);
    let conflict = f.batch(&p, vec![attempt("review", 2, Some("approve"))])?;
    assert!(f.apply("worker", conflict).is_err());
    Ok(())
}

#[test]
fn offline_meter_cannot_exceed_scope_or_spend_after_timeout() -> Result<()> {
    let mut f = Federation::new("alpha", 100)?;
    let (p, id) = f.reserve()?;
    let a = attempt("review", 1, None);
    let forged = p.sign_batch(&f.binding, "payer", &Identity::generate(), vec![a.clone()])?;
    assert!(f.apply("worker", forged).is_err());
    let mut oversized = attempt("proof", 1, None);
    oversized.usage = LlmUsage {
        prompt_tokens: 30,
        completion_tokens: 0,
        total_tokens: 30,
    };
    let mut invalid = attempt("proof", 1, None);
    invalid.usage.total_tokens = 0;
    let mut overflow = oversized.clone();
    overflow.usage.prompt_tokens = u64::MAX;
    overflow.usage.total_tokens = u64::MAX;
    for bad in [
        invalid,
        oversized,
        overflow,
        attempt("other", 1, None),
        attempt("proof", 2, None),
    ] {
        let batch = f.batch(&p, vec![a.clone(), bad])?;
        assert!(f.apply("worker", batch).is_err());
    }
    let signed = f.batch(&p, vec![a])?;
    f.now = 100;
    assert!(f.apply("worker", signed).is_err());
    f.apply("payer", Action::Expire { session: id })?;
    assert_eq!(f.state.balance("payer"), 100);
    Ok(())
}

#[test]
fn disputes_freeze_escrow_even_across_expiry() -> Result<()> {
    let mut f = Federation::new("alpha", 100)?;
    let (p, id) = f.reserve()?;
    let action = f.batch(&p, vec![attempt("review", 1, Some("reject"))])?;
    f.apply(
        "payer",
        Action::Freeze {
            session: id.clone(),
        },
    )?;
    assert!(f.apply("worker", action.clone()).is_err());
    f.now = 200;
    assert!(
        f.apply(
            "payer",
            Action::Expire {
                session: id.clone()
            }
        )
        .is_err()
    );
    let Action::Settle { session, batch } = action else {
        unreachable!()
    };
    let resolve = Action::Resolve {
        session,
        batch: Some(batch),
    };
    assert!(f.apply("worker", resolve.clone()).is_err());
    f.apply("admin", resolve)?;
    assert_eq!(f.state.session(&id).unwrap().status, Status::Closed);
    assert_eq!(f.state.balance("payer"), 86);
    assert_eq!(f.state.balance("worker"), 14);
    Ok(())
}

#[test]
fn clearing_survives_partition_lost_ack_and_replay() -> Result<()> {
    let mut a = Federation::new("a", 100)?;
    let mut b = Federation::new("b", 0)?;
    let signer = Identity::generate();
    let mut t = Transfer {
        source: authority(&a.binding)?,
        destination: authority(&b.binding)?,
        nonce: "transfer".into(),
        payer: "payer".into(),
        recipient: "worker".into(),
        amount: 60,
    };
    let export = Action::Export {
        transfer: t.clone(),
    };
    assert!(a.apply("worker", export.clone()).is_err());
    a.apply("payer", export.clone())?;
    a.apply("payer", export)?;
    assert_eq!(a.state.balance("payer"), 40);
    assert_eq!(a.state.supply() + b.state.supply() + t.amount, 100);
    assert!(a.reserve().is_err());
    a.state = serde_json::from_slice(&serde_json::to_vec(&a.state).unwrap()).unwrap();
    let order = a.state.sign_export(&t.id()?, &signer)?;
    assert!(b.apply("worker", order.clone()).is_err());
    let pin = Action::TrustSource {
        source: t.source.clone(),
        signer: signer.peer_id().to_string(),
        limit: 60,
    };
    b.apply("admin", pin.clone())?;
    assert!(
        b.apply(
            "worker",
            a.state.sign_export(&t.id()?, &Identity::generate())?
        )
        .is_err()
    );
    b.apply("worker", order.clone())?;
    b.state = serde_json::from_slice(&serde_json::to_vec(&b.state).unwrap()).unwrap();
    b.apply("worker", order)?;
    assert_eq!(a.state.supply() + b.state.supply(), 100);
    assert_eq!(b.state.balance("worker"), 60);
    t.amount = 1;
    assert!(
        a.apply(
            "payer",
            Action::Export {
                transfer: t.clone()
            }
        )
        .is_err()
    );
    t.nonce = "second".into();
    a.apply(
        "payer",
        Action::Export {
            transfer: t.clone(),
        },
    )?;
    b.apply("admin", pin)?;
    assert!(
        b.apply("worker", a.state.sign_export(&t.id()?, &signer)?)
            .is_err()
    );
    assert_eq!(a.state.supply() + b.state.supply() + t.amount, 100);
    Ok(())
}

#[test]
fn journal_wire_binds_meter_to_authority_and_full_permit() -> Result<()> {
    use state::governance::Action as JournalAction;

    let mut f = Federation::new("alpha", 100)?;
    let (p, session) = f.reserve()?;
    let items = vec![attempt("review", 1, Some("reject"))];
    let mut other = f.binding.clone();
    other.namespace = "beta".into();
    let action = p.sign_batch(&other, "payer", &f.meter, items.clone())?;
    let Action::Settle { batch, .. } = action else {
        unreachable!()
    };
    assert!(
        f.apply(
            "worker",
            Action::Settle {
                session: session.clone(),
                batch
            }
        )
        .is_err()
    );

    let mut changed = p.clone();
    changed.per_completion = 1;
    assert!(
        f.apply("worker", f.batch(&changed, items.clone())?)
            .is_err()
    );
    let command = JournalAction::<Credits>::Domain(f.batch(&p, items)?);
    let wire = serde_json::to_vec(&command).unwrap();
    let decoded: JournalAction<Credits> = serde_json::from_slice(&wire).unwrap();
    assert_eq!(command, decoded);
    let JournalAction::Domain(action) = decoded else {
        unreachable!()
    };
    f.apply("worker", action)?;
    f.binding = other;
    f.now = 100;
    assert!(f.apply("payer", Action::Expire { session }).is_err());
    Ok(())
}
