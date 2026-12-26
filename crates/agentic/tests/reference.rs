//! Run the same MCP services against local inference or deterministic HTTP fixtures.
#![cfg(target_os = "linux")]
mod support;
use agentic::{
    Error, Result, artifact, content,
    reference::Plan,
    verification::{Job, Source, dispatch, verify_export},
};
use axum::{Json, Router, routing::post};
use protocol::{digest, research::*};
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};
use support::Net;
use tokio::net::TcpListener;

struct Model {
    url: String,
    id: String,
    family: String,
}
impl Model {
    fn local(label: &str) -> Result<Self> {
        let get = |field: &str| {
            std::env::var(format!("MIST_MODEL_{label}_{field}")).map_err(Error::protocol)
        };
        Ok(Self {
            url: get("URL")?,
            id: get("ID")?,
            family: get("FAMILY")?,
        })
    }
}

fn example(claim: &str) -> Result<Job> {
    let sources = BTreeMap::from([
        ("spec/operation".to_string(), "sum".to_string()),
        ("numbers".into(), "5 7".into()),
    ]);
    let files = sources
        .iter()
        .map(|(name, text)| (name.as_str(), text.as_bytes()));
    Ok(Job {
        task: "sum".into(),
        result: claim.into(),
        request: VerifyRequest {
            artifact_id: ArtifactId(format!("sum-{claim}")),
            content_digest: merkle::root(files.clone()).ok_or(Error::Denied)?,
            specification_digest: merkle::prefixed_root("spec", files).ok_or(Error::Denied)?,
            sources,
            policy: SoundnessPolicy {
                reject_unproven_stubs: true,
                reject_specification_drift: true,
                reject_undeclared_axioms: true,
                timeout_ms: 60_000,
                max_memory_bytes: 1 << 30,
            },
        },
    })
}

async fn exercise(models: [Model; 2], fixture: bool) -> Result<()> {
    assert_ne!(models[0].url, models[1].url);
    assert_ne!(models[0].id, models[1].id);
    assert_ne!(models[0].family, models[1].family);
    let net = Net::start("reference", 1, 3, Default::default()).await?;
    let store = tempfile::tempdir()?;
    let admin = net.client(0, 0)?;
    let binding = net.manifest.binding();
    let mut sources = vec![];
    let mut servers = vec![];
    for i in 0..3 {
        let device = net.peer(i + 1);
        let model = i.checked_sub(1).map(|index| &models[index]);
        let profile = VerifierProfile {
            verifier_id: VerifierId(device.clone()),
            organization: format!("lab-{i}"),
            toolchain_version: env!("CARGO_PKG_VERSION").into(),
            toolchain_name: model.map_or_else(|| "rust-sum".into(), |m| m.id.clone()),
            check: model.map_or(CheckKind::Reproduction, |m| CheckKind::ModelReview {
                family: m.family.clone(),
            }),
            environment_digest: digest(include_bytes!("../src/reference.rs")),
        };
        admin
            .apply(Action::SetResearchVerifier {
                profile: profile.clone(),
                enabled: true,
            })
            .await?;
        let bearer_file = net.directory.path().join(format!("{i}.token"));
        artifact::create_nonce(&bearer_file)?;
        let socket = TcpListener::bind("127.0.0.1:0").await?;
        let listen = socket.local_addr()?;
        let app = Plan {
            listen,
            binding: binding.clone(),
            profile: profile.clone(),
            key_file: net.paths[i + 1].clone(),
            evidence_dir: store.path().join("objects"),
            bearer_file: bearer_file.clone(),
            model_endpoint: model.map(|m| m.url.clone()),
        }
        .router()?;
        servers.push(tokio::spawn(async move { axum::serve(socket, app).await }));
        sources.push(Source {
            endpoint: format!("http://{listen}/mcp"),
            profile,
            device,
            bearer_file: Some(bearer_file),
            units: 1,
        });
    }
    let mut saved = vec![];
    for claim in ["12", "11"] {
        let job = example(claim)?;
        let req = &job.request;
        admin
            .apply(Action::Register {
                artifact: ResearchArtifact {
                    artifact_id: req.artifact_id.clone(),
                    content_digest: req.content_digest.clone(),
                    kind: ArtifactKind::Experiment,
                    dependencies: vec![],
                    author_commitment: attribution::commitment(
                        &net.peer(0),
                        "reference-nonce",
                        &req.artifact_id.0,
                        &req.content_digest,
                    ),
                },
            })
            .await?;
        let report = dispatch(&binding, &job, &sources, 3, Duration::from_secs(60)).await?;
        let expected = if claim == "12" {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Failed
        };
        assert_eq!(report.checks[0].as_ref().unwrap().status, expected);
        let unanimous = report
            .checks
            .iter()
            .all(|reply| reply.as_ref().is_ok_and(|r| r.status == expected));
        let verdict = if unanimous {
            expected
        } else {
            VerificationStatus::Uncertain
        };
        assert_eq!(report.verdict, verdict);
        if fixture {
            assert!(unanimous);
        }
        for (idx, result) in report.checks.into_iter().enumerate() {
            let receipt = result?;
            println!(
                "claim={claim} source={} status={:?} verdict={:?} evidence={}",
                receipt.verifier_profile.toolchain_name,
                receipt.status,
                report.verdict,
                receipt.evidence_digest
            );
            net.client(idx + 1, 0)?
                .apply(Action::RecordReceipt { receipt })
                .await?;
        }
        let state = net
            .host(0)?
            .runtime
            .federation
            .cluster()
            .ok_or(Error::Denied)?
            .store
            .state()
            .await;
        let consensus = &state.domain.research.artifacts[&req.artifact_id].consensus;
        assert_eq!(
            serde_json::to_value(consensus).map_err(Error::protocol)?,
            json!(verdict)
        );
        let pin = digest(&serde_json::to_vec(&state).map_err(Error::protocol)?);
        let bundle = admin.export_receipt_bundle(&req.artifact_id.0).await?;
        saved.push((job, state, pin, bundle));
    }
    if fixture {
        let report = dispatch(
            &binding,
            &example("13")?,
            &sources,
            3,
            Duration::from_secs(5),
        )
        .await?;
        assert_eq!(report.verdict, VerificationStatus::Uncertain);
        assert!(report.checks.iter().all(Result::is_ok));
        let report = dispatch(
            &binding,
            &example("14")?,
            &sources,
            3,
            Duration::from_secs(1),
        )
        .await?;
        assert_eq!(report.verdict, VerificationStatus::Uncertain);
        assert!(matches!(report.checks[2], Err(Error::Timeout)));
        let mut unsigned = sources.clone();
        unsigned[0].bearer_file = None;
        let report = dispatch(
            &binding,
            &example("12")?,
            &unsigned,
            3,
            Duration::from_secs(5),
        )
        .await?;
        assert!(report.checks[0].is_err());
        assert_eq!(report.verdict, VerificationStatus::Uncertain);
    } else {
        let report = dispatch(
            &binding,
            &example("14")?,
            &sources,
            3,
            Duration::from_millis(1),
        )
        .await?;
        assert!(
            report
                .checks
                .iter()
                .any(|check| matches!(check, Err(Error::Timeout)))
        );
        assert_eq!(report.verdict, VerificationStatus::Uncertain);
        println!("1 ms deadline elapsed with verdict={:?}", report.verdict);
    }
    for server in servers {
        server.abort();
    }
    net.close().await?;
    for (job, state, pin, bundle) in saved {
        verify_export(&state, &pin, &job, &bundle, |id| {
            content::evidence(&store.path().join("objects"), id)
        })?;
        println!(
            "offline claim={} verified inclusion of all three receipts against {pin}",
            job.result
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires two independently configured local model endpoints"]
async fn live() -> Result<()> {
    exercise([Model::local("A")?, Model::local("B")?], false).await
}

async fn mock(id: &'static str) -> Result<Model> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/v1/chat/completions", listener.local_addr()?);
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(request): Json<Value>| async move {
            assert_eq!(request["model"], id);
            let prompt = request["messages"][0]["content"].as_str().unwrap();
            if id == "b" && prompt.contains("14?") {
                std::future::pending::<()>().await;
            }
            let content = if prompt.contains("12?") || (id == "a" && prompt.contains("13?")) {
                "YES"
            } else {
                "NO"
            };
            Json(json!({"model":id,"choices":[{"message":{"content":content}}]}))
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await });
    Ok(Model {
        url,
        id: id.into(),
        family: id.into(),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_sum_receipts_and_offline_inclusion() -> Result<()> {
    exercise([mock("a").await?, mock("b").await?], true).await
}
