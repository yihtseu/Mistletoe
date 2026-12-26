//! Accelerated, independent single-node domains. See docs/scale.md for scope.
use protocol::{TrustBusinessBinding, agentic::*};
use serde_json::json;
use state::{
    Context, CoreView, Domain, Error, Result,
    agentic::{Agentic, AgenticState, usage_report},
    governance::Member,
};
use std::{collections::BTreeSet, thread, time::Instant};

const USERS: usize = 10;
const ROUNDS: usize = 10;
const ROUND_SECONDS: usize = 86_400 / ROUNDS;
const TTL_MS: u64 = 10_000;
const UNITS: u64 = 3;

#[derive(Default)]
struct Stats {
    completed: u64,
    failed: u64,
    cancelled: u64,
    snapshot_bytes: u64,
    restore_ns: u64,
    worst_restore_ns: u64,
    latency: Vec<u64>,
}

impl Stats {
    fn record(&mut self, start: Instant) {
        let micros = start.elapsed().as_micros() as usize;
        // One-microsecond bins through 10ms. Record longer tails logarithmically.
        let bin = if micros < 10_000 {
            micros
        } else {
            10_000 + (micros / 10_000).ilog2() as usize
        };
        if self.latency.len() <= bin {
            self.latency.resize(bin + 1, 0);
        }
        self.latency[bin] += 1;
    }
    fn percentile_us(&self, p: u64) -> u64 {
        let mut target = (self.latency.iter().sum::<u64>() * p).div_ceil(100);
        for (bin, &n) in self.latency.iter().enumerate() {
            if target <= n {
                return if bin < 10_000 {
                    bin as u64 + 1
                } else {
                    10_000 << (bin - 9_999)
                };
            }
            target -= n;
        }
        panic!("empty stage");
    }
    fn merge(&mut self, other: Self) {
        self.completed += other.completed;
        self.failed += other.failed;
        self.cancelled += other.cancelled;
        self.snapshot_bytes += other.snapshot_bytes;
        self.restore_ns += other.restore_ns;
        self.worst_restore_ns = self.worst_restore_ns.max(other.worst_restore_ns);
        self.latency
            .resize(self.latency.len().max(other.latency.len()), 0);
        for (count, n) in self.latency.iter_mut().zip(other.latency) {
            *count += n;
        }
    }
}

// Audit the restored grant and replay each result from its committed input.
// Both checks are local. No network verifier or model is simulated.
fn audit_results(state: &AgenticState, stats: &mut Stats) -> Result<()> {
    for (id, task) in &state.tasks {
        let grant = &state.capabilities[&task.capability];
        assert_eq!(id, &task_id(&task.actor, &task.key));
        assert_eq!(grant.owner, task.owner);
        assert_eq!(grant.grant.agent, task.actor);
        assert!(grant.grant.tools.contains(&task.tool));
        assert_eq!(task.units, UNITS);
        let (receipt, failed) = match &task.state {
            TaskState::Cancelled => {
                stats.cancelled += 1;
                continue;
            }
            TaskState::Succeeded { receipt } => (receipt, false),
            TaskState::Failed { receipt } => (receipt, true),
            _ => return Err(Error::Conflict),
        };
        assert_eq!(task.attempt, 1);
        let input: serde_json::Value =
            serde_json::from_str(&task.arguments_json).map_err(Error::protocol)?;
        let n = input["n"].as_u64().ok_or(Error::Denied)?;
        let output: u64 = serde_json::from_str(&receipt.output_json).map_err(Error::protocol)?;
        assert_eq!(failed, receipt.is_error);
        assert_eq!(failed, n.checked_pow(2) != Some(output));
        stats.failed += u64::from(failed);
        stats.completed += 1;
    }
    Ok(())
}

// Each simulated node has its own binding, ten distinct active agents and
// one executor. Every agent also owns its own grant.
fn node(id: usize, stats: &mut Stats) -> Result<()> {
    let users: Vec<_> = (0..USERS)
        .map(|i| format!("agent-{}", id * USERS + i))
        .collect();
    let worker = format!("worker-{id}");
    let members = users
        .iter()
        .chain([&worker])
        .map(|name| {
            (
                name.clone(),
                Member {
                    device: name.clone(),
                    club: "lab".into(),
                    roles: BTreeSet::new(),
                    additional_devices: BTreeSet::new(),
                },
            )
        })
        .collect();
    let core = CoreView {
        binding: &TrustBusinessBinding {
            genesis: protocol::digest(worker.as_bytes()),
            namespace: "scale".into(),
            audience: worker.clone(),
            service: "agentic".into(),
            club: "lab".into(),
        },
        admins: &BTreeSet::from([worker.clone()]),
        members: &members,
    };
    let mut ledger = AgenticState::default();
    let mut revision = 0;
    let mut apply = |actor: &str, now_ms: u64, action| {
        let ctx = Context {
            core,
            actor,
            now_ms,
            approved: false,
            revision,
        };
        Agentic::transition(&mut ledger, &ctx, action)?;
        revision += 1;
        Ok::<_, Error>(())
    };
    let tool = ToolId("square".into());
    apply(
        &worker,
        0,
        Action::RegisterTool {
            tool: Tool {
                id: tool.clone(),
                service: "local".into(),
                name: "square".into(),
                description: String::new(),
                input_schema: json!({"type":"object"}),
                executors: BTreeSet::from([worker.clone()]),
                allowed_owners: users.iter().cloned().collect(),
                units: UNITS,
                requires_approval: false,
                enabled: true,
            },
        },
    )?;
    for user in &users {
        apply(
            user,
            0,
            Action::Grant {
                grant: Grant {
                    id: CapabilityId(user.clone()),
                    agent: user.clone(),
                    tools: BTreeSet::from([tool.clone()]),
                    fixed_arguments: Default::default(),
                    max_calls: ROUNDS as u64,
                    max_units: UNITS * ROUNDS as u64,
                    ttl_ms: 86_400_000,
                },
            },
        )?;
    }
    for round in 0..ROUNDS {
        let now = ((round * ROUND_SECONDS + id % ROUND_SECONDS) * 1000) as u64;
        for (i, user) in users.iter().enumerate() {
            let started = Instant::now();
            let key = round.to_string();
            let task = task_id(user, &key);
            let n = (id * USERS * ROUNDS + round * USERS + i) as u64;
            apply(
                user,
                now,
                Action::Submit {
                    key,
                    capability: CapabilityId(user.clone()),
                    tool: tool.clone(),
                    arguments_json: format!(r#"{{"n":{n}}}"#),
                    ttl_ms: TTL_MS,
                },
            )?;
            let outcome = (i + round) % USERS;
            if outcome == 0 {
                apply(user, now, Action::Cancel { task })?;
            } else {
                apply(
                    &worker,
                    now,
                    Action::Claim {
                        task: task.clone(),
                        lease_ms: TTL_MS,
                    },
                )?;
                apply(
                    &worker,
                    now,
                    Action::Start {
                        task: task.clone(),
                        attempt: 1,
                    },
                )?;
                let failed = outcome == 1;
                let output = if failed { n * n + 1 } else { n * n };
                apply(
                    &worker,
                    now,
                    Action::Complete {
                        task,
                        attempt: 1,
                        receipt: Receipt {
                            output_json: output.to_string(),
                            is_error: failed,
                        },
                    },
                )?;
            }
            stats.record(started);
        }
    }
    let bytes = serde_json::to_vec(&ledger).map_err(Error::protocol)?;
    stats.snapshot_bytes += bytes.len() as u64;
    let start = Instant::now();
    let mut restored: AgenticState = serde_json::from_slice(&bytes).map_err(Error::protocol)?;
    let ns = start.elapsed().as_nanos() as u64;
    stats.restore_ns += ns;
    stats.worst_restore_ns = stats.worst_restore_ns.max(ns);
    assert_eq!(restored, ledger);
    assert_eq!(restored.tasks.len(), USERS * ROUNDS);
    audit_results(&restored, stats)?;
    let usage = usage_report(&restored);
    // Exercise reconstructed expiry indexes before accepting recovery.
    Agentic::transition(
        &mut restored,
        &Context {
            core,
            actor: &worker,
            now_ms: 86_400_000,
            revision,
            approved: false,
        },
        Action::Tick,
    )?;
    assert!(restored.tasks.is_empty() && restored.capabilities.is_empty());
    assert_eq!(restored.archived_tasks.len(), USERS * ROUNDS);
    assert_eq!(usage_report(&restored), usage);
    assert_eq!(usage.len(), USERS);
    let calls = (ROUNDS - 1) as u64;
    for row in usage {
        let budget = &ledger.capabilities[&CapabilityId(row.owner)];
        assert_eq!(
            (budget.used_calls, budget.used_units),
            (calls, calls * UNITS)
        );
        assert_eq!((budget.reserved_calls, budget.reserved_units), (0, 0));
        assert_eq!((row.calls, row.units), (calls, u128::from(calls * UNITS)));
    }
    Ok(())
}

fn stage(nodes: usize, workers: usize) -> Result<serde_json::Value> {
    let start = Instant::now();
    let mut stats = Stats::default();
    thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|first| {
                scope.spawn(move || {
                    let mut local = Stats::default();
                    for id in (first..nodes).step_by(workers) {
                        node(id, &mut local)?;
                    }
                    Ok::<_, Error>(local)
                })
            })
            .collect();
        for handle in handles {
            stats.merge(handle.join().unwrap()?);
        }
        Ok::<_, Error>(())
    })?;
    let elapsed = start.elapsed().as_secs_f64();
    let tasks = (nodes * USERS * ROUNDS) as u64;
    assert_eq!(stats.latency.iter().sum::<u64>(), tasks);
    assert_eq!(stats.completed, tasks * 9 / 10);
    assert_eq!(stats.failed, tasks / 10);
    assert_eq!(stats.cancelled, tasks / 10);
    let rate = tasks as f64 / elapsed;
    let peak = nodes.div_ceil(ROUND_SECONDS) * USERS;
    let p99 = stats.percentile_us(99);
    // Do not advance when the measured local workload misses its simulated
    // arrival rate, deadline or budget. No network or inference is included.
    assert!(rate >= peak as f64);
    assert!(p99 < TTL_MS * 1000);
    assert!(stats.worst_restore_ns < ROUND_SECONDS as u64 * 1_000_000_000);
    Ok(json!({
        "simulated_nodes":nodes,"live_nodes":0,"workers":workers,"active_users":nodes*USERS,
        "tasks":tasks,"success":stats.completed-stats.failed,"failed":stats.failed,
        "cancelled":stats.cancelled,"local_checks_per_receipt":2,"external_verification_fanout":0,
        "scheduled_peak_tasks_per_s":peak,"elapsed_s":elapsed,"observed_tasks_per_s":rate,
        "p50_us_upper":stats.percentile_us(50),"p95_us_upper":stats.percentile_us(95),"p99_us_upper":p99,
        "mean_restore_us":stats.restore_ns as f64/nodes as f64/1000.0,
        "max_restore_us":stats.worst_restore_ns.div_ceil(1000),
        "charged_units":stats.completed*UNITS,"snapshot_bytes_per_task":stats.snapshot_bytes as f64/tasks as f64,
        "worker_slot_us_per_task":elapsed*workers as f64*1e6/tasks as f64
    }))
}

#[test]
fn sample_domain() -> Result<()> {
    let sample = stage(2, 2)?;
    assert_eq!(sample["charged_units"], 540);
    Ok(())
}

#[test]
#[ignore = "executes up to 111,110,000 simulated tasks"]
fn simulated_scale() -> Result<()> {
    let workers = thread::available_parallelism()?.get();
    let limit: usize = std::env::var("MISTLETOE_SCALE_STAGE")
        .map_or(Ok(5), |s| s.parse().map_err(Error::protocol))?;
    assert!((1..=5).contains(&limit));
    for number in 1..=limit {
        let nodes = 10usize.pow(number as u32 + 1);
        let mut result = stage(nodes, workers.min(nodes))?;
        result["stage"] = json!(format!("M{number}"));
        println!("{result}");
    }
    Ok(())
}
