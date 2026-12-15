use super::*;
use protocol::{AiAllowance, Cid, LlmUsage, PointAccount};
use state::governance::Member;

const INITIAL_POINTS: u64 = 100;
const INPUT: &[u8] = b"workflow input";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct DefaultDomain;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct TestState {
    executed: bool,
    artifact: Option<String>,
    balances: BTreeMap<PointAccount, u64>,
    allowance: u64,
    files: BTreeMap<String, Vec<u8>>,
    review_required: bool,
    clubs: BTreeSet<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type")]
enum TestAction {
    #[serde(rename = "test.execute")]
    Execute,
}

impl Domain for DefaultDomain {
    type State = TestState;
    type Action = TestAction;

    fn transition(state: &mut Self::State, ctx: &Context<'_>, _: Self::Action) -> Result<()> {
        if !ctx.approved {
            return Err(Error::Denied);
        }
        state.executed = true;
        Ok(())
    }
}

impl Workflow for DefaultDomain {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct BusinessDomain;

impl Domain for BusinessDomain {
    type State = TestState;
    type Action = TestAction;

    fn transition(state: &mut Self::State, ctx: &Context<'_>, action: Self::Action) -> Result<()> {
        DefaultDomain::transition(state, ctx, action)
    }
}

fn payer() -> PointAccount {
    PointAccount {
        club: "office".into(),
        member: "worker".into(),
    }
}

fn allowance() -> AiAllowance {
    AiAllowance {
        scope: "test".into(),
        epoch: 1,
    }
}

impl Workflow for BusinessDomain {
    fn point_balance(state: &Self::State, account: &PointAccount) -> Result<u64> {
        state.balances.get(account).copied().ok_or(Error::NotFound)
    }

    fn debit_points(state: &mut Self::State, account: &PointAccount, amount: u64) -> Result<()> {
        let balance = state.balances.get_mut(account).ok_or(Error::NotFound)?;
        *balance = balance.checked_sub(amount).ok_or(Error::Denied)?;
        Ok(())
    }

    fn credit_points(state: &mut Self::State, account: &PointAccount, amount: u64) -> Result<()> {
        let balance = state.balances.entry(account.clone()).or_default();
        *balance = balance.checked_add(amount).ok_or(Error::Capacity)?;
        Ok(())
    }

    fn workflow_payer(_: &Self::State, _: &Self::Action) -> Result<(PointAccount, AiAllowance)> {
        Ok((payer(), allowance()))
    }

    fn debit_ai_allowance(
        state: &mut Self::State,
        account: &PointAccount,
        grant: &AiAllowance,
        amount: u64,
    ) -> Result<()> {
        if account != &payer() || grant != &allowance() {
            return Err(Error::Denied);
        }
        state.allowance = state.allowance.checked_sub(amount).ok_or(Error::Denied)?;
        Ok(())
    }

    fn refund_ai_allowance(
        state: &mut Self::State,
        account: &PointAccount,
        grant: &AiAllowance,
        amount: u64,
    ) -> Result<()> {
        if account != &payer() || grant != &allowance() {
            return Err(Error::Denied);
        }
        state.allowance = state.allowance.checked_add(amount).ok_or(Error::Capacity)?;
        Ok(())
    }

    fn ai_document_action(_: &str, member: &str, worker: &str) -> Result<Self::Action> {
        if member != "worker" || worker != "worker" {
            return Err(Error::Denied);
        }
        Ok(TestAction::Execute)
    }

    fn artifact(state: &Self::State, cid: &str) -> Result<Vec<u8>> {
        state.files.get(cid).cloned().ok_or(Error::NotFound)
    }

    fn review_artifact(_: &Self::State, _: &Self::Action) -> Result<String> {
        Ok(Cid::of(INPUT, false).to_string())
    }

    fn workflow_input(_: &Self::State, _: &Self::Action) -> Result<Vec<u8>> {
        Ok(INPUT.to_vec())
    }

    fn workflow_worker(_: &Self::State, _: &Self::Action) -> Option<String> {
        Some("worker".into())
    }

    fn requires_ai_review(state: &Self::State, _: &Self::Action) -> bool {
        state.review_required
    }

    fn approval_clubs(state: &Self::State, _: &Self::Action) -> Result<BTreeSet<String>> {
        Ok(state.clubs.clone())
    }

    fn transition_with_artifact(
        state: &mut Self::State,
        ctx: &Context<'_>,
        action: Self::Action,
        artifact: Option<String>,
    ) -> Result<()> {
        Self::transition(state, ctx, action)?;
        state.artifact = artifact;
        Ok(())
    }
}

fn with_context<T>(approved: bool, f: impl FnOnce(&Context<'_>) -> T) -> T {
    let admins = ["device".into()].into();
    let members = [(
        "worker".into(),
        Member {
            club: "office".into(),
            device: "device".into(),
            additional_devices: BTreeSet::new(),
            roles: ["president".into()].into(),
        },
    )]
    .into();
    f(&Context {
        actor: "device",
        now_ms: 1,
        revision: 0,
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
        approved,
    })
}

#[test]
fn workflow_defaults_preserve_denials_and_transition() {
    let mut state = TestState::default();
    let account = payer();
    let grant = allowance();
    let action = TestAction::Execute;
    assert!(matches!(
        DefaultDomain::point_balance(&state, &account),
        Err(Error::Denied)
    ));
    assert!(matches!(
        DefaultDomain::debit_points(&mut state, &account, 1),
        Err(Error::Denied)
    ));
    assert!(matches!(
        DefaultDomain::credit_points(&mut state, &account, 1),
        Err(Error::Denied)
    ));
    assert!(matches!(
        DefaultDomain::workflow_payer(&state, &action),
        Err(Error::Denied)
    ));
    assert!(matches!(
        DefaultDomain::debit_ai_allowance(&mut state, &account, &grant, 1),
        Err(Error::Denied)
    ));
    assert!(matches!(
        DefaultDomain::refund_ai_allowance(&mut state, &account, &grant, 1),
        Err(Error::Denied)
    ));
    assert!(matches!(
        DefaultDomain::ai_document_action("id", "member", "worker"),
        Err(Error::Denied)
    ));
    assert!(matches!(
        DefaultDomain::artifact(&state, "cid"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        DefaultDomain::review_artifact(&state, &action),
        Err(Error::Denied)
    ));
    assert!(matches!(
        DefaultDomain::workflow_input(&state, &action),
        Err(Error::Denied)
    ));
    assert_eq!(DefaultDomain::workflow_worker(&state, &action), None);
    assert!(!DefaultDomain::requires_ai_review(&state, &action));
    assert!(
        DefaultDomain::approval_clubs(&state, &action)
            .unwrap()
            .is_empty()
    );
    with_context(false, |ctx| {
        assert!(matches!(
            DefaultDomain::transition_with_artifact(
                &mut state,
                ctx,
                action.clone(),
                Some("ignored".into())
            ),
            Err(Error::Denied)
        ))
    });
    assert_eq!(state, TestState::default());
    with_context(true, |ctx| {
        DefaultDomain::transition_with_artifact(&mut state, ctx, action, Some("ignored".into()))
            .unwrap()
    });
    assert!(state.executed);
    assert_eq!(state.artifact, None);
}

#[test]
fn workflow_defaults_execute_member_approval() {
    let mut state = FlowsState::<DefaultDomain>::default();
    with_context(false, |ctx| {
        for action in [
            FlowAction::InstallTemplate {
                id: "template".into(),
                template: Template {
                    name: "Approval".into(),
                    payload_kinds: ["test.execute".into()].into(),
                    stages: vec![Stage {
                        name: "Member".into(),
                        approver: Approver::Member {
                            member: "worker".into(),
                        },
                        timeout_ms: None,
                        on_timeout: TimeoutPolicy::Reject,
                    }],
                },
            },
            FlowAction::Start {
                id: "request".into(),
                template: "template".into(),
                max_points: 0,
                payload: TestAction::Execute,
                input: None,
            },
            FlowAction::Approve {
                instance: "request".into(),
                comment_hash: protocol::digest(b"approved"),
            },
            FlowAction::Execute {
                instance: "request".into(),
            },
        ] {
            Flows::<DefaultDomain>::transition(&mut state, ctx, action).unwrap();
        }
    });
    assert_eq!(state.flows["request"].status, Status::Executed);
    assert!(state.inner.executed);
    assert_eq!(state.inner.artifact, None);
}

fn business_state() -> FlowsState<BusinessDomain> {
    let mut state = FlowsState::<BusinessDomain>::default();
    state.inner.balances.insert(payer(), INITIAL_POINTS);
    state.inner.allowance = INITIAL_POINTS;
    state
        .inner
        .files
        .insert(Cid::of(INPUT, false).to_string(), INPUT.to_vec());
    state.ai_pricing.insert(
        "model".into(),
        ai::AiPricing {
            base_points: 1,
            input_points_per_1k: 1,
            output_points_per_1k: 1,
            max_input_tokens: 1000,
            settlement: ai::Settlement::Burn,
        },
    );
    state.ai_workers.insert(
        "worker".into(),
        ai::AiWorker {
            models: ["model".into()].into(),
            active: true,
        },
    );
    state
}

fn start_requirements(mode: AiMode) -> FlowAction<BusinessDomain> {
    FlowAction::StartRequirements {
        id: "request".into(),
        payload: TestAction::Execute,
        input: Cid::of(INPUT, false),
        stage: Stage {
            name: "AI".into(),
            approver: Approver::Ai {
                mode,
                worker: "worker".into(),
                model: "model".into(),
                purpose: "test".into(),
                privacy: protocol::Privacy::Sensitive,
                max_tokens: 1000,
            },
            timeout_ms: None,
            on_timeout: TimeoutPolicy::Reject,
        },
    }
}

#[test]
fn workflow_hooks_drive_ai_generation_and_settlement() {
    for settlement in [ai::Settlement::Burn, ai::Settlement::ProviderReward] {
        let mut state = business_state();
        state.ai_pricing.get_mut("model").unwrap().settlement = settlement;
        with_context(false, |ctx| {
            Flows::<BusinessDomain>::transition(
                &mut state,
                ctx,
                start_requirements(AiMode::Generate),
            )
            .unwrap();
            assert_eq!(state.inner.balances[&payer()], INITIAL_POINTS - 3);
            assert_eq!(state.inner.allowance, INITIAL_POINTS - 3);
            let job = ai_job(&state, "request").unwrap().unwrap();
            assert_eq!(job.worker, "worker");
            assert_eq!(job.input, Cid::of(INPUT, false));
            Flows::<BusinessDomain>::transition(
                &mut state,
                ctx,
                FlowAction::ClaimAi {
                    instance: job.instance.clone(),
                    job: job.job.clone(),
                    attempt: job.attempt,
                },
            )
            .unwrap();
            let output = Cid::of(b"generated document", false);
            state
                .inner
                .files
                .insert(output.to_string(), b"generated document".to_vec());
            Flows::<BusinessDomain>::transition(
                &mut state,
                ctx,
                FlowAction::FinishAi {
                    instance: job.instance,
                    job: job.job,
                    attempt: job.attempt,
                    output: Some(output.clone()),
                    usage: Some(LlmUsage {
                        prompt_tokens: 1,
                        completion_tokens: 1,
                        total_tokens: 2,
                    }),
                    error: None,
                },
            )
            .unwrap();
            let record = &state.flows["request"].records[0];
            assert_eq!(record.escrowed_points, 0);
            assert_eq!(record.refunded_points, 1);
            assert_eq!(record.ai_runs[0].charged_points, 2);
            assert_eq!(state.inner.allowance, INITIAL_POINTS - 2);
            let burned = if settlement == ai::Settlement::Burn {
                2
            } else {
                0
            };
            assert_eq!(state.ai_burned_points, burned);
            assert_eq!(state.inner.balances[&payer()], INITIAL_POINTS - burned);
            Flows::<BusinessDomain>::transition(
                &mut state,
                ctx,
                FlowAction::Execute {
                    instance: "request".into(),
                },
            )
            .unwrap();
            assert_eq!(state.inner.artifact, Some(output.to_string()));
        });
        assert!(state.inner.executed);
        assert_eq!(state.flows["request"].status, Status::Executed);
    }
}

#[test]
fn workflow_hooks_enforce_review_and_refund_cancelled_escrow() {
    let mut state = business_state();
    state.inner.review_required = true;
    state.inner.clubs.insert("office".into());
    with_context(false, |ctx| {
        assert!(matches!(
            Flows::<BusinessDomain>::transition(
                &mut state,
                ctx,
                start_requirements(AiMode::Generate)
            ),
            Err(Error::Denied)
        ));
        assert!(state.flows.is_empty());
        Flows::<BusinessDomain>::transition(&mut state, ctx, start_requirements(AiMode::Review))
            .unwrap();
        assert_eq!(
            template_for(&state.flow_templates, &state.flows["request"])
                .unwrap()
                .stages
                .len(),
            2
        );
        assert_eq!(
            ai_job(&state, "request").unwrap().unwrap().input,
            Cid::of(INPUT, false)
        );
        Flows::<BusinessDomain>::transition(
            &mut state,
            ctx,
            FlowAction::Cancel {
                instance: "request".into(),
            },
        )
        .unwrap();
    });
    assert_eq!(state.inner.balances[&payer()], INITIAL_POINTS);
    assert_eq!(state.inner.allowance, INITIAL_POINTS);
    assert_eq!(state.flows["request"].records[0].refunded_points, 3);
    assert_eq!(state.flows["request"].status, Status::Cancelled);
    assert!(!state.inner.executed);
    assert!(matches!(
        BusinessDomain::ai_document_action("id", "worker", "worker"),
        Ok(TestAction::Execute)
    ));
}
