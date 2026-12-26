//! Run with `cargo run -p mistletoe-agentic --example verify -- plan.json`.
//! The trusted plan supplies the domain, verifier devices and endpoints.
//! The services must expose a read-only MCP `verify` tool taking a Job and
//! returning a signed VerificationReceipt in structuredContent.
use agentic::{
    Error, Result, config,
    verification::{Job, Source, dispatch},
};
use protocol::TrustBusinessBinding;
use serde::Deserialize;
use serde_json::json;
use std::{path::Path, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    binding: TrustBusinessBinding,
    job: Job,
    sources: Vec<Source>,
    max_units: u64,
    timeout_ms: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or_else(|| Error::protocol("expected a plan file"))?;
    let plan: Plan = config::read_json(Path::new(&path))?;
    let report = dispatch(
        &plan.binding,
        &plan.job,
        &plan.sources,
        plan.max_units,
        Duration::from_millis(plan.timeout_ms),
    )
    .await?;
    let checks: Vec<_> = plan
        .sources
        .iter()
        .zip(report.checks)
        .map(|(source, check)| match check {
            Ok(receipt) => json!({"receipt":receipt}),
            Err(error) => {
                json!({"verifier":source.profile.verifier_id, "failure":error.failure().code})
            }
        })
        .collect();
    println!(
        "{}",
        json!({"checks":checks,"verdict":report.verdict,"reserved_units":report.reserved_units})
    );
    Ok(())
}
