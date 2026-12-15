use events::office::{
    Phase, Window,
    activities::{Activities, validate_approval},
    files::FileStore,
    points::{self, BudgetAuthorization},
    workflows::{Report, ReportKind, ReportStatus},
};
use protocol::{PointAccount, Result};
use state::{Context, CoreView, governance::Member};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn office_activity_and_report_lifecycle_without_game_state() -> Result<()> {
    let admins = BTreeSet::new();
    let members = BTreeMap::from([(
        "alice".into(),
        Member {
            club: "a".into(),
            device: "device".into(),
            additional_devices: BTreeSet::new(),
            roles: ["president".into()].into(),
        },
    )]);
    let mut ctx = Context {
        actor: "device",
        now_ms: 1,
        revision: 1,
        core: CoreView {
            binding: &protocol::TrustBusinessBinding {
                genesis: String::new(),
                namespace: String::new(),
                audience: String::new(),
                service: String::new(),
                club: String::new(),
            },
            admins: &admins,
            members: &members,
        },
        approved: false,
    };
    let mut files = FileStore::default();
    let mut events = BTreeMap::new();
    let mut tasks = BTreeMap::new();
    let mut signups = BTreeMap::new();
    let mut checkins = BTreeMap::new();
    let mut activities = Activities {
        files: &mut files,
        events: &mut events,
        tasks: &mut tasks,
        signups: &mut signups,
        checkins: &mut checkins,
    };
    activities.create(
        &ctx,
        "meeting".into(),
        "Meeting".into(),
        "a".repeat(64),
        Window {
            opens_ms: 100,
            closes_ms: 200,
            starts_ms: 300,
        },
    )?;
    activities.add_task(&ctx, "meeting".into(), "task".into(), "Venue".into(), None)?;
    activities.assign(&ctx, "task".into(), "alice".into())?;
    activities.complete(&ctx, "task".into())?;
    activities.set_phase(&ctx, "meeting", Phase::Review, false)?;
    assert!(validate_approval(&ctx, &BTreeSet::new()).is_err());
    ctx.approved = true;
    validate_approval(&ctx, &BTreeSet::new())?;
    let event = activities.events.get_mut("meeting").unwrap();
    assert!(event.approve(0, BTreeSet::new()).is_err());
    event.approve(1, BTreeSet::new())?;
    activities.set_phase(&ctx, "meeting", Phase::Open, false)?;
    assert!(activities.events["meeting"].signup_ready(99).is_err());
    activities.events["meeting"].signup_ready(100)?;
    assert!(activities.events["meeting"].signup_ready(200).is_err());
    activities.signup("meeting".into(), "alice")?;
    ctx.now_ms = 299;
    assert!(activities.checkin(&ctx, "meeting".into(), None).is_err());
    ctx.now_ms = 300;
    activities.checkin(&ctx, "meeting".into(), None)?;
    assert!(activities.cancel_signup(&ctx, "meeting".into()).is_err());
    activities.set_phase(&ctx, "meeting", Phase::Done, false)?;

    let output = protocol::Cid::of(b"report", false);
    let mut report = Report {
        club: "a".into(),
        creator: "alice".into(),
        kind: ReportKind::MuaAnnual,
        period_start_ms: 0,
        period_end_ms: 100,
        recipient: "MUA".into(),
        requirements: output.clone(),
        evidence: output.clone(),
        output: None,
        status: ReportStatus::Generating,
        version: 1,
        worker: "alice".into(),
    };
    assert!(report.generated(&ctx, 0, output.clone()).is_err());
    report.generated(&ctx, 1, output.clone())?;
    let publication = report.publish(&ctx)?;
    assert_eq!(publication.output, output);
    assert_eq!(publication.published_ms, 300);
    assert!(report.publish(&ctx).is_err());
    report.revise(&ctx, output)?;
    assert_eq!(report.version, 2);
    assert_eq!(report.status, ReportStatus::Draft);
    Ok(())
}

#[test]
fn office_budget_refunds_do_not_restore_replaced_authorizations() -> Result<()> {
    let account = PointAccount {
        club: "a".into(),
        member: "alice".into(),
    };
    let mut balances = BTreeMap::new();
    points::credit(&mut balances, &account, 100)?;
    points::debit(&mut balances, &account, 25)?;
    assert_eq!(points::balance(&balances, &account), 75);
    assert!(points::debit(&mut balances, &account, 76).is_err());
    let mut allowances = BTreeMap::from([(
        "report:annual".into(),
        BudgetAuthorization {
            account: account.clone(),
            epoch: 1,
            remaining_points: 50,
        },
    )]);
    let (_, allowance) = points::workflow_payer(&allowances, "report:annual".into())?;
    points::debit_allowance(&mut allowances, &account, &allowance, 20)?;
    points::refund_allowance(&mut allowances, &account, &allowance, 5)?;
    assert_eq!(allowances["report:annual"].remaining_points, 35);
    allowances.get_mut("report:annual").unwrap().epoch = 2;
    points::refund_allowance(&mut allowances, &account, &allowance, 20)?;
    assert_eq!(allowances["report:annual"].remaining_points, 35);
    assert!(points::debit_allowance(&mut allowances, &account, &allowance, 1).is_err());
    Ok(())
}
