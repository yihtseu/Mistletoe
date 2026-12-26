//! In-memory domain baseline. Excludes journal, network and signature costs.
use protocol::{TrustBusinessBinding, agentic::*};
use state::{
    Context, CoreView, Domain, Error, Result,
    agentic::{Agentic, AgenticState, Outcome},
    governance::Member,
};
use std::{collections::BTreeSet, time::Instant};

#[test]
fn task_capacity() -> Result<()> {
    exercise_capacity(None)
}

/// Domain-only byte ceilings. The journal must also fit the surrounding state.
#[test]
#[ignore = "reports serialized sizes for fixed task argument lengths"]
fn task_snapshot_cost() -> Result<()> {
    for bytes in [2, descriptor().len(), 4096, 8192, MAX_JSON_BYTES] {
        exercise_capacity(Some(bytes))?;
    }
    Ok(())
}

fn descriptor() -> String {
    serde_json::json!({(ARGUMENT_REFERENCE): protocol::digest(&[b'x';8192]), "scope":"allowed"})
        .to_string()
}

fn exercise_capacity(profile: Option<usize>) -> Result<()> {
    let members = ["owner", "agent", "worker"]
        .into_iter()
        .map(|name| {
            (
                name.to_owned(),
                Member {
                    club: "lab".into(),
                    device: name.into(),
                    additional_devices: BTreeSet::new(),
                    roles: BTreeSet::new(),
                },
            )
        })
        .collect();
    let mut ctx = Context {
        actor: "owner",
        now_ms: 100,
        revision: 0,
        approved: false,
        core: CoreView {
            binding: &TrustBusinessBinding {
                genesis: protocol::digest(b"capacity"),
                namespace: "capacity".into(),
                audience: "owner".into(),
                service: "agentic".into(),
                club: "lab".into(),
            },
            admins: &BTreeSet::from(["owner".into()]),
            members: &members,
        },
    };
    let mut state = AgenticState::default();
    let tool = ToolId("echo".into());
    let capability = CapabilityId("budget".into());
    Agentic::transition(
        &mut state,
        &ctx,
        Action::RegisterTool {
            tool: Tool {
                id: tool.clone(),
                service: "local".into(),
                name: "echo".into(),
                description: String::new(),
                input_schema: serde_json::json!({"type":"object"}),
                executors: BTreeSet::from(["worker".into()]),
                allowed_owners: BTreeSet::from(["owner".into()]),
                units: 1,
                requires_approval: false,
                enabled: true,
            },
        },
    )?;
    ctx.revision += 1;
    // Leave budget for one more task to isolate the record limit.
    Agentic::transition(
        &mut state,
        &ctx,
        Action::Grant {
            grant: Grant {
                id: capability.clone(),
                agent: "agent".into(),
                tools: BTreeSet::from([tool.clone()]),
                fixed_arguments: Default::default(),
                max_calls: MAX_TASKS as u64 + 1,
                max_units: MAX_TASKS as u64 + 1,
                ttl_ms: 10_000,
            },
        },
    )?;
    ctx.actor = "agent";
    let arguments = match profile {
        None | Some(2) => "{}".to_owned(),
        Some(bytes) if bytes == descriptor().len() => descriptor(),
        Some(bytes) => format!(r#"{{"x":"{}"}}"#, "a".repeat(bytes - 8)),
    };
    let submit = |id: usize| Action::Submit {
        key: format!("task-{id}"),
        capability: capability.clone(),
        tool: tool.clone(),
        arguments_json: arguments.clone(),
        ttl_ms: 1000,
    };
    let mut samples = Vec::with_capacity(MAX_TASKS);
    let mut last_fitting = 0;
    for id in 0..MAX_TASKS {
        ctx.revision += 1;
        let action = submit(id);
        let start = Instant::now();
        Agentic::transition(&mut state, &ctx, action)?;
        samples.push(start.elapsed().as_nanos());
        if let Some(bytes) = profile {
            // Each queued record contains at least its raw argument length.
            // Skip counts that cannot approach the limit for this fixture.
            const LIMIT: usize = 8 * 1024 * 1024 - 1024;
            if samples.len() == MAX_TASKS || samples.len() * (bytes + 512) >= LIMIT {
                let size = serde_json::to_vec(&state).map_err(Error::protocol)?.len();
                if size > LIMIT || samples.len() == MAX_TASKS {
                    if size > LIMIT {
                        assert_eq!(last_fitting + 1, samples.len(), "skipped the boundary");
                    }
                    println!(
                        "argument_bytes={bytes} tasks={} domain_bytes={size} over_limit={}",
                        samples.len(),
                        size > LIMIT
                    );
                    return Ok(());
                }
                last_fitting = samples.len();
            }
        } else if [1, 100, 1000, MAX_TASKS].contains(&samples.len()) {
            let bytes = serde_json::to_vec(&state).map_err(Error::protocol)?.len();
            println!("tasks={} state_json_bytes={bytes}", samples.len());
        }
    }
    samples.sort_unstable();
    let percentile = |p: usize| samples[(p * samples.len()).div_ceil(100) - 1];
    println!(
        "submit_ns p50={} p95={} p99={}",
        percentile(50),
        percentile(95),
        percentile(99)
    );

    assert_eq!(state.tasks.len(), MAX_TASKS);
    assert_eq!(
        state.capabilities[&capability].reserved_calls,
        MAX_TASKS as u64
    );
    let before = state.clone();
    Agentic::transition(&mut state, &ctx, Action::Tick)?;
    Agentic::transition(&mut state, &ctx, submit(0))?;
    assert!(matches!(
        Agentic::transition(&mut state, &ctx, submit(MAX_TASKS)),
        Err(Error::Capacity)
    ));
    assert_eq!(state, before);

    // A cancelled record can make room immediately, before its TTL.
    Agentic::transition(
        &mut state,
        &ctx,
        Action::Cancel {
            task: task_id("agent", "task-0"),
        },
    )?;
    Agentic::transition(&mut state, &ctx, submit(MAX_TASKS))?;
    assert_eq!(state.tasks.len(), MAX_TASKS);
    assert_eq!(
        state.archived_tasks[&task_id("agent", "task-0")].outcome,
        Outcome::Cancelled
    );

    // Restore indices at a snapshot boundary and replay the same tick.
    let snapshot = serde_json::to_vec(&state).map_err(Error::protocol)?;
    let mut restored = serde_json::from_slice(&snapshot).map_err(Error::protocol)?;
    assert_eq!(state, restored);
    ctx.now_ms = 1100;
    Agentic::transition(&mut state, &ctx, Action::Tick)?;
    Agentic::transition(&mut restored, &ctx, Action::Tick)?;
    assert_eq!(state, restored);
    assert!(state.tasks.is_empty());
    assert_eq!(
        state
            .archived_tasks
            .values()
            .filter(|t| t.outcome == Outcome::Expired)
            .count(),
        MAX_TASKS
    );
    let archived = serde_json::to_vec(&state).map_err(Error::protocol)?.len();
    println!(
        "archived={} state_json_bytes={archived}",
        state.archived_tasks.len()
    );
    assert!(archived < snapshot.len());

    let before = state.clone();
    Agentic::transition(&mut state, &ctx, submit(0))?;
    Agentic::transition(&mut state, &ctx, submit(1))?;
    let mut changed = submit(1);
    if let Action::Submit { arguments_json, .. } = &mut changed {
        *arguments_json = r#"{"changed":true}"#.into();
    }
    assert!(matches!(
        Agentic::transition(&mut state, &ctx, changed),
        Err(Error::Conflict)
    ));
    assert_eq!(state, before);
    let grant = &state.capabilities[&capability];
    assert_eq!(
        (
            grant.reserved_calls,
            grant.reserved_units,
            grant.used_calls,
            grant.used_units
        ),
        (0, 0, 0, 0)
    );
    Agentic::transition(&mut state, &ctx, submit(MAX_TASKS + 1))?;
    assert_eq!(state.tasks.len(), 1);
    assert_eq!(state.capabilities[&capability].reserved_calls, 1);

    // A skipped tick can span both a running lease and the grant itself.
    // Queued work must release reservations even when another result is unknown.
    ctx.actor = "owner";
    let mut second = state.capabilities[&capability].grant.clone();
    second.id = CapabilityId("second".into());
    second.ttl_ms = 9000;
    Agentic::transition(&mut state, &ctx, Action::Grant { grant: second })?;
    ctx.actor = "agent";
    Agentic::transition(&mut state, &ctx, submit(MAX_TASKS + 2))?;
    let task = task_id("agent", &format!("task-{}", MAX_TASKS + 1));
    ctx.actor = "worker";
    Agentic::transition(
        &mut state,
        &ctx,
        Action::Claim {
            task: task.clone(),
            lease_ms: 50,
        },
    )?;
    Agentic::transition(
        &mut state,
        &ctx,
        Action::Start {
            task: task.clone(),
            attempt: 1,
        },
    )?;
    ctx.now_ms = 10100;
    Agentic::transition(&mut state, &ctx, Action::Tick)?;
    assert!(state.capabilities.is_empty());
    assert_eq!(state.archived_capabilities.len(), 2);
    assert_eq!(state.archived_capabilities[&capability].used_calls, 1);
    assert_eq!(state.tasks.len(), 1);
    assert!(matches!(
        state.tasks[&task].state,
        TaskState::Uncertain { .. }
    ));
    ctx.actor = "owner";
    assert!(
        Agentic::transition(
            &mut state,
            &ctx,
            Action::Resolve {
                task: task.clone(),
                outcome: Resolution::Retry
            }
        )
        .is_err()
    );
    Agentic::transition(
        &mut state,
        &ctx,
        Action::Resolve {
            task: task.clone(),
            outcome: Resolution::Record {
                receipt: Receipt {
                    output_json: "{}".into(),
                    is_error: false,
                },
            },
        },
    )?;
    Agentic::transition(&mut state, &ctx, Action::Tick)?;
    assert!(state.tasks.is_empty());
    assert_eq!(state.archived_tasks[&task].outcome, Outcome::Succeeded);
    assert_eq!(state::agentic::usage_report(&state)[0].calls, 1);
    Ok(())
}
