use super::*;
use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header::CONTENT_TYPE},
    response::Response,
    routing::post,
};
use llm_gateway::{ApiDialect, Config, Provider};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{net::TcpListener, task::JoinHandle};

const MODEL: &str = "fixture-model";
const SUPPORT: &str =
    r#"{"decision":"approve","summary":"The source reproduces the claimed effect.","issues":[]}"#;
const CONTRADICT: &str = r#"{"decision":"reject","summary":"The source shows no such effect.","issues":["measured effect is absent"]}"#;
const INCONCLUSIVE: &str = r#"{"decision":"changes_requested","summary":"The excerpt lacks the measured endpoint.","issues":["endpoint not reported"]}"#;
const MALFORMED: &str = "the model rambled without review JSON";

#[derive(Clone)]
enum MockPlan {
    Always500,
    /// Substring of the review context mapped to the exact review output.
    Reviews(BTreeMap<&'static str, &'static str>),
}

#[derive(Clone)]
struct MockState {
    hits: Arc<AtomicUsize>,
    plan: Arc<Mutex<MockPlan>>,
}

struct MockProvider {
    url: String,
    state: MockState,
    server: JoinHandle<()>,
}

async fn mock_provider(plan: MockPlan) -> MockProvider {
    let state = MockState {
        hits: Arc::new(AtomicUsize::new(0)),
        plan: Arc::new(Mutex::new(plan)),
    };
    let app = Router::new()
        .route("/v1/chat/completions", post(handler))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    MockProvider { url, state, server }
}

async fn handler(State(state): State<MockState>, Json(body): Json<Value>) -> Response {
    state.hits.fetch_add(1, Ordering::SeqCst);
    let (status, text) = match &*state.plan.lock().unwrap() {
        MockPlan::Always500 => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "provider boom".to_owned(),
        ),
        MockPlan::Reviews(reviews) => {
            let context = body["messages"][1]["content"].as_str().unwrap_or_default();
            let review = reviews
                .iter()
                .find(|(key, _)| context.contains(*key))
                .map(|(_, review)| *review)
                .unwrap_or(MALFORMED);
            (StatusCode::OK, sse_chat(review))
        }
    };
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/event-stream")
        .body(text.into())
        .unwrap()
}

/// Chat-completions dialect stream: one content delta, a stop reason, usage,
/// and the `[DONE]` terminator the gateway decoder requires.
fn sse_chat(content: &str) -> String {
    let events = [
        json!({"choices":[{"index":0,"delta":{"content":content},"finish_reason":null}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}),
        json!({"choices":[],"usage":{"prompt_tokens":17,"completion_tokens":9,"total_tokens":26}}),
    ];
    let mut body = String::new();
    for event in events {
        body.push_str(&format!("data: {event}\n\n"));
    }
    body.push_str("data: [DONE]\n\n");
    body
}

fn gateway(url: &str) -> Gateway {
    Gateway::new(Config {
        providers: vec![Provider {
            id: "mock".into(),
            protocol: ApiDialect::ChatCompletions,
            url: url.into(),
            key_env: None,
            key_file: None,
            authentication: None,
            models: [MODEL.into()].into(),
            capabilities: BTreeSet::new(),
            context_tokens: 8192,
        }],
        concurrency: 4,
    })
    .unwrap()
}

fn checker(url: &str) -> CrossChecker {
    CrossChecker::new(gateway(url), MODEL.into()).unwrap()
}

fn claim() -> Claim {
    Claim {
        claim_id: "claim-1".into(),
        statement: "The catalyst raises reaction yield by 20%.".into(),
        artifact: Some(ArtifactId("bafy-claim-artifact".into())),
    }
}

fn source(id: &str, kind: SourceKind, reference: &str) -> Source {
    Source {
        source_id: id.into(),
        kind,
        reference: reference.into(),
        excerpt: format!("Measurements recorded in {reference}."),
    }
}

fn reviews(entries: &[(&'static str, &'static str)]) -> MockPlan {
    MockPlan::Reviews(entries.iter().copied().collect())
}

/// Independent recomputation of the documented evidence framing, so the
/// digest assertions pin the encoding rather than re-calling the library.
fn expected_digest(claim: &Claim, framed: &[(&str, &str, &[u8])]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(EVIDENCE_DOMAIN);
    let mut frame = |bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    };
    frame(claim.claim_id.as_bytes());
    frame(claim.statement.as_bytes());
    frame(
        claim
            .artifact
            .as_ref()
            .map(|id| id.0.as_str())
            .unwrap_or("")
            .as_bytes(),
    );
    for (source_id, decision, rationale) in framed {
        frame(source_id.as_bytes());
        frame(decision.as_bytes());
        frame(rationale);
    }
    protocol::research::merkle::hex(hasher.finalize())
}

#[tokio::test]
async fn corroborated_when_all_sources_support() {
    let mock = mock_provider(reviews(&[("ref-a", SUPPORT), ("ref-b", SUPPORT)])).await;
    let report = checker(&mock.url)
        .cross_check(
            &claim(),
            &[
                source("src-a", SourceKind::Dataset, "ref-a"),
                source("src-b", SourceKind::Literature, "ref-b"),
            ],
        )
        .await
        .unwrap();
    assert_eq!(report.claim_id, "claim-1");
    assert_eq!(report.outcome, CrossCheckOutcome::Corroborated);
    assert!(report.conflicts.is_empty());
    assert_eq!(report.verdicts.len(), 2);
    for (verdict, id) in report.verdicts.iter().zip(["src-a", "src-b"]) {
        assert_eq!(verdict.source_id, id);
        assert_eq!(verdict.decision, Verdict::Supports);
        assert_eq!(verdict.reason, None);
        assert_eq!(
            verdict.rationale_digest,
            protocol::digest(SUPPORT.as_bytes())
        );
    }
    protocol::validate_digest(&report.evidence_digest).unwrap();
    mock.server.abort();
}

#[tokio::test]
async fn conflicted_records_opposing_pair_and_commits_to_rationales() {
    let mock = mock_provider(reviews(&[("ref-a", SUPPORT), ("ref-b", CONTRADICT)])).await;
    let sources = [
        source("src-a", SourceKind::Dataset, "ref-a"),
        source("src-b", SourceKind::ReproductionLog, "ref-b"),
    ];
    let report = checker(&mock.url)
        .cross_check(&claim(), &sources)
        .await
        .unwrap();
    assert_eq!(report.outcome, CrossCheckOutcome::Conflicted);
    assert_eq!(
        report.conflicts,
        vec![Conflict {
            support: "src-a".into(),
            contradict: "src-b".into(),
        }]
    );
    assert_eq!(report.verdicts[0].decision, Verdict::Supports);
    assert_eq!(report.verdicts[1].decision, Verdict::Contradicts);
    assert_eq!(
        report.verdicts[1].rationale_digest,
        protocol::digest(CONTRADICT.as_bytes())
    );
    // Both rationales (and the contradicting verdict) feed the digest input.
    let expected = expected_digest(
        &claim(),
        &[
            ("src-a", "supports", SUPPORT.as_bytes()),
            ("src-b", "contradicts", CONTRADICT.as_bytes()),
        ],
    );
    assert_eq!(report.evidence_digest, expected);
    // Flipping either rationale changes the digest.
    let flipped = expected_digest(
        &claim(),
        &[
            ("src-a", "supports", SUPPORT.as_bytes()),
            ("src-b", "contradicts", MALFORMED.as_bytes()),
        ],
    );
    assert_ne!(report.evidence_digest, flipped);
    mock.server.abort();
}

#[tokio::test]
async fn insufficient_when_no_source_supports() {
    let mock = mock_provider(reviews(&[("ref-a", INCONCLUSIVE), ("ref-b", CONTRADICT)])).await;
    let report = checker(&mock.url)
        .cross_check(
            &claim(),
            &[
                source("src-a", SourceKind::Dataset, "ref-a"),
                source("src-b", SourceKind::Literature, "ref-b"),
            ],
        )
        .await
        .unwrap();
    // Contradiction without corroboration is not a conflicted claim.
    assert_eq!(report.outcome, CrossCheckOutcome::Insufficient);
    assert!(report.conflicts.is_empty());
    assert_eq!(report.verdicts[0].decision, Verdict::Inconclusive);
    assert_eq!(report.verdicts[1].decision, Verdict::Contradicts);
    assert_eq!(report.verdicts[0].reason, None);
    mock.server.abort();
}

#[tokio::test]
async fn malformed_review_output_marks_inconclusive_with_reason() {
    let mock = mock_provider(reviews(&[("ref-a", MALFORMED)])).await;
    let report = checker(&mock.url)
        .cross_check(&claim(), &[source("src-a", SourceKind::Dataset, "ref-a")])
        .await
        .unwrap();
    assert_eq!(report.outcome, CrossCheckOutcome::Insufficient);
    assert_eq!(report.verdicts.len(), 1);
    let verdict = &report.verdicts[0];
    assert_eq!(verdict.decision, Verdict::Inconclusive);
    assert_eq!(verdict.reason.as_deref(), Some("invalid AI review output"));
    assert_eq!(
        verdict.rationale_digest,
        protocol::digest("invalid AI review output".as_bytes())
    );
    mock.server.abort();
}

#[tokio::test]
async fn provider_failure_marks_inconclusive_and_never_retries() {
    let mock = mock_provider(MockPlan::Always500).await;
    let report = checker(&mock.url)
        .cross_check(&claim(), &[source("src-a", SourceKind::Dataset, "ref-a")])
        .await
        .unwrap();
    assert_eq!(report.outcome, CrossCheckOutcome::Insufficient);
    assert_eq!(report.verdicts[0].decision, Verdict::Inconclusive);
    assert_eq!(
        report.verdicts[0].reason.as_deref(),
        Some("provider request failed")
    );
    assert_eq!(
        report.verdicts[0].rationale_digest,
        protocol::digest("provider request failed".as_bytes())
    );
    assert_eq!(mock.state.hits.load(Ordering::SeqCst), 1);
    mock.server.abort();
}

#[tokio::test]
async fn evidence_digest_is_stable_across_identical_runs() {
    let mock = mock_provider(reviews(&[("ref-a", SUPPORT), ("ref-b", INCONCLUSIVE)])).await;
    let checker = checker(&mock.url);
    let sources = [
        source("src-a", SourceKind::Dataset, "ref-a"),
        source("src-b", SourceKind::ReproductionLog, "ref-b"),
    ];
    let first = checker.cross_check(&claim(), &sources).await.unwrap();
    let second = checker.cross_check(&claim(), &sources).await.unwrap();
    assert_eq!(first, second);
    assert_eq!(mock.state.hits.load(Ordering::SeqCst), 4);
    mock.server.abort();
}

#[test]
fn template_satisfies_flows_template_invariants() {
    // flows keeps `validate_template` private and crosscheck may not depend
    // on the state crate to drive `InstallTemplate`, so this mirrors the
    // syntactic checks of flows' own validator against the template.
    let kinds = [
        SourceKind::Dataset,
        SourceKind::Literature,
        SourceKind::ReproductionLog,
    ];
    let template = template(MODEL, &kinds).unwrap();
    protocol::validate_identifier(&template.name).unwrap();
    assert!(!template.stages.is_empty() && template.stages.len() <= 16);
    assert!(!template.payload_kinds.is_empty() && template.payload_kinds.len() <= 64);
    for kind in &template.payload_kinds {
        protocol::validate_identifier(kind).unwrap();
        assert!(kind.contains('.') && !kind.starts_with("flows."));
    }
    assert_eq!(template.stages.len(), kinds.len() + 1);
    let mut names = BTreeSet::new();
    for (index, stage) in template.stages.iter().enumerate() {
        protocol::validate_identifier(&stage.name).unwrap();
        assert!(names.insert(stage.name.clone()));
        assert!(stage.timeout_ms.is_none() || stage.timeout_ms.is_some_and(|ms| ms > 0));
        assert_eq!(stage.on_timeout, TimeoutPolicy::Reject);
        match &stage.approver {
            Approver::Ai {
                mode,
                worker,
                model,
                purpose,
                max_tokens,
                ..
            } => {
                assert_eq!(*mode, AiMode::Review);
                assert_eq!(worker, CROSSCHECK_SERVICE);
                assert_eq!(model, MODEL);
                assert_eq!(purpose, REVIEW_PURPOSE);
                assert!(*max_tokens > 0 && *max_tokens <= flows::MAX_AI_OUTPUT_TOKENS);
                assert!(index < kinds.len());
            }
            Approver::Member { member } => {
                assert_eq!(stage.name, AGGREGATE_STAGE);
                assert_eq!(member, CROSSCHECK_SERVICE);
                assert_eq!(index, kinds.len());
            }
            _ => panic!("unexpected approver"),
        }
    }
    // Templates install from JSON actions; the value must round-trip.
    let encoded = serde_json::to_vec(&template).unwrap();
    let decoded: Template = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded, template);
}

#[test]
fn template_rejects_empty_and_excess_sources() {
    assert!(template(MODEL, &[]).is_err());
    let kinds = vec![SourceKind::Dataset; MAX_SOURCES + 1];
    assert!(template(MODEL, &kinds).is_err());
    assert!(template("", &[SourceKind::Dataset]).is_err());
}

#[test]
fn verdict_mapping_from_flows_decisions() {
    assert_eq!(Verdict::from(AiDecision::Approve), Verdict::Supports);
    assert_eq!(Verdict::from(AiDecision::Reject), Verdict::Contradicts);
    assert_eq!(
        Verdict::from(AiDecision::ChangesRequested),
        Verdict::Inconclusive
    );
    assert_eq!(Verdict::Supports.as_str(), "supports");
    assert_eq!(Verdict::Contradicts.as_str(), "contradicts");
    assert_eq!(Verdict::Inconclusive.as_str(), "inconclusive");
    assert_eq!(SourceKind::Dataset.as_str(), "dataset");
    assert_eq!(SourceKind::Literature.as_str(), "literature");
    assert_eq!(SourceKind::ReproductionLog.as_str(), "reproduction_log");
}

#[test]
fn checker_requires_a_supported_model() {
    let gateway = gateway("http://127.0.0.1:9/v1/chat/completions");
    assert!(CrossChecker::new(gateway, "missing-model".into()).is_err());
}
