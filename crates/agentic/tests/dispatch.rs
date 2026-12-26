//! Local MCP reproduction service plus two simulated model reviewers.
use agentic::{
    Error, Result,
    verification::{Job, Source, dispatch},
};
use axum::{Json, Router, routing::post};
use identity::Identity;
use protocol::{TrustBusinessBinding, digest, research::*};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::Barrier;

fn job() -> Result<Job> {
    let sources = BTreeMap::from([
        ("spec/operation".to_string(), "sum".to_string()),
        ("numbers".into(), "5 7".into()),
    ]);
    let files = sources
        .iter()
        .map(|(path, content)| (path.as_str(), content.as_bytes()));
    Ok(Job {
        task: "sum".into(),
        result: "12".into(),
        request: VerifyRequest {
            artifact_id: ArtifactId("sum".into()),
            content_digest: merkle::root(files.clone()).ok_or(Error::Denied)?,
            specification_digest: merkle::prefixed_root("spec", files).ok_or(Error::Denied)?,
            sources,
            policy: SoundnessPolicy {
                reject_unproven_stubs: true,
                reject_specification_drift: true,
                reject_undeclared_axioms: true,
                timeout_ms: 5_000,
                max_memory_bytes: 1 << 20,
            },
        },
    })
}

#[derive(Clone)]
struct Verifier {
    i: u8,
    key: Arc<Identity>,
    profile: VerifierProfile,
    binding: TrustBusinessBinding,
    calls: Arc<AtomicUsize>,
    barrier: Arc<Barrier>,
}

async fn verify(
    axum::extract::State(verifier): axum::extract::State<Verifier>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let Verifier {
        i,
        key,
        profile,
        binding,
        calls,
        barrier,
    } = verifier;
    assert_eq!(body["method"], "tools/call");
    assert_eq!(body["params"]["name"], "verify");
    calls.fetch_add(1, Ordering::SeqCst);
    barrier.wait().await;
    let job: Job = serde_json::from_value(body["params"]["arguments"].clone()).unwrap();
    let status = if i == 0 {
        assert_eq!(job.request.sources["spec/operation"], job.task);
        let sum: i64 = job.request.sources["numbers"]
            .split_whitespace()
            .map(|n| n.parse::<i64>().unwrap())
            .sum();
        if sum.to_string() == job.result {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Failed
        }
    } else {
        if job.result == "stall" && i == 2 {
            std::future::pending::<()>().await;
        }
        if job.result == "12" || (job.result == "13" && i == 1) {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Failed
        }
    };
    let receipt = job
        .sign(
            &binding,
            &key,
            VerifyOutcome {
                artifact_id: job.request.artifact_id.clone(),
                verifier_profile: profile,
                status,
                evidence_digest: digest(format!("{i}:{status:?}").as_bytes()),
                resource: ResourceUsage {
                    elapsed_ms: 1,
                    peak_memory_bytes: 128,
                },
                violations: vec![],
            },
        )
        .unwrap();
    Json(
        json!({"jsonrpc":"2.0","id":body["id"], "result":{"content":[],"structuredContent":receipt}}),
    )
}

#[tokio::test]
async fn independent_checks_obey_one_budget_and_deadline() -> Result<()> {
    let binding = TrustBusinessBinding {
        genesis: digest(b"genesis"),
        namespace: "governance".into(),
        audience: "operator".into(),
        service: "research".into(),
        club: "group".into(),
    };
    let mut job = job()?;
    let mut sources = Vec::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(3));
    for i in 0..3 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let key = Arc::new(Identity::generate());
        let device = key.peer_id().to_string();
        let profile = VerifierProfile {
            verifier_id: VerifierId(device.clone()),
            organization: format!("organization-{i}"),
            check: if i == 0 {
                CheckKind::Reproduction
            } else {
                CheckKind::ModelReview {
                    family: format!("family-{i}"),
                }
            },
            toolchain_name: format!("service-{i}"),
            toolchain_version: "1".into(),
            environment_digest: digest(&[i]),
        };
        sources.push(Source {
            bearer_file: None,
            endpoint: format!("http://{}/mcp", listener.local_addr()?),
            device,
            profile: profile.clone(),
            units: 2,
        });
        let app = Router::new()
            .route("/mcp", post(verify))
            .with_state(Verifier {
                i,
                key,
                profile,
                binding: binding.clone(),
                calls: calls.clone(),
                barrier: barrier.clone(),
            });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    }
    let limit = Duration::from_secs(5);
    assert!(matches!(
        dispatch(&binding, &job, &sources, 5, limit).await,
        Err(Error::Capacity)
    ));
    let mut repeated = sources.clone();
    repeated[2].profile.check = sources[1].profile.check.clone();
    assert!(matches!(
        dispatch(&binding, &job, &repeated, 6, limit).await,
        Err(Error::Conflict)
    ));
    let mut drift = job.clone();
    drift
        .request
        .sources
        .insert("spec/operation".into(), "product".into());
    assert!(matches!(
        dispatch(&binding, &drift, &sources, 6, limit).await,
        Err(Error::Denied)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    for (result, verdict) in [
        ("12", VerificationStatus::Verified),
        ("11", VerificationStatus::Failed),
        ("13", VerificationStatus::Uncertain),
    ] {
        job.result = result.into();
        let report = dispatch(&binding, &job, &sources, 6, limit).await?;
        assert_eq!(report.reserved_units, 6);
        assert!(report.checks.iter().all(Result::is_ok), "{report:?}");
        assert_eq!(report.verdict, verdict);
    }
    job.result = "stall".into();
    let report = dispatch(&binding, &job, &sources, 6, Duration::from_secs(1)).await?;
    assert_eq!(report.verdict, VerificationStatus::Uncertain);
    assert!(report.checks[0].is_ok() && report.checks[1].is_ok());
    assert!(matches!(report.checks[2], Err(Error::Timeout)));
    assert_eq!(calls.load(Ordering::SeqCst), 12);
    Ok(())
}
