#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! AI multi-source cross-checking flows for empirical research claims.
//!
//! Empirical cross-checking records auditable evidence and conflict reports
//! rather than binary truth claims. Each submitted [`Claim`] is reviewed
//! against every independent [`Source`] by an AI reviewer executed through
//! the provider [`Gateway`]; the per-source verdicts are then aggregated by
//! deterministic Rust into an [`EvidenceReport`].
//!
//! ## Verdict mapping
//!
//! Source reviews reuse the flows AI review vocabulary. A source review is a
//! `flows::AiReview`, and the provider reply is parsed with
//! [`flows::validate_ai_output`] in [`flows::AiMode::Review`] mode. The
//! review decisions map onto evidence verdicts as follows:
//!
//! | `flows::AiDecision`   | [`Verdict`]     | Meaning                                        |
//! |-----------------------|-----------------|------------------------------------------------|
//! | `Approve`             | `Supports`      | the source corroborates the claim              |
//! | `Reject`              | `Contradicts`   | the source contradicts the claim               |
//! | `ChangesRequested`    | `Inconclusive`  | excerpt insufficient, ambiguous, or unrelated  |
//!
//! Contradicting verdicts are first-class report data: they are recorded in
//! [`EvidenceReport::conflicts`] and produce [`CrossCheckOutcome::Conflicted`],
//! which the research layer maps to `protocol::research::VerificationStatus::
//! Uncertain`. Uncertain results require an explicit authorized resolve
//! action upstream; they are never retried automatically.
//!
//! ## Deterministic cross-check workflow
//!
//! [`template`] builds the `flows::Template` describing the deterministic
//! cross-check workflow: one `flows::Approver::Ai` review stage per source
//! under check, plus a final `crosscheck.aggregate` stage. The aggregation
//! stage is approved by the deterministic cross-check service itself (the
//! `crosscheck` member) rather than by an AI or a human: its approval is the
//! service's deterministic aggregation signature over the review stage
//! results. The aggregation arithmetic lives in this crate
//! ([`CrossChecker::cross_check`]), never in a model.
//!
//! ## Evidence digest
//!
//! `EvidenceReport::evidence_digest` commits to the framed encoding:
//!
//! ```text
//! frame(x) = u64be(len(x)) || x
//! digest = sha256(EVIDENCE_DOMAIN
//!                 || frame(claim_id) || frame(statement) || frame(artifact_id)
//!                 || for each verdict in source order:
//!                    frame(source_id) || frame(decision) || frame(rationale))
//! ```
//!
//! where `decision` is the lowercase verdict name and `rationale` is the raw
//! review output bytes for reviewed sources, or the recorded reason bytes for
//! inconclusive verdicts without a review. The digest contains no timestamps,
//! so identical runs over identical inputs produce identical reports.
//!
//! ## No silent retries
//!
//! A gateway or provider failure, malformed or truncated model output never
//! fails the whole report and is never retried inside one report: the
//! affected source is recorded as `Verdict::Inconclusive` with the reason
//! stored in [`SourceVerdict::reason`]. Escalating an inconclusive source is
//! an explicit upstream decision.

use flows::{AiDecision, AiMode, Approver, Stage, Template, TimeoutPolicy};
use llm_gateway::Gateway;
use protocol::research::ArtifactId;
pub use protocol::{Error, Result};
use protocol::{LlmRequest, Privacy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Domain separator of [`EvidenceReport::evidence_digest`]; see the crate
/// documentation for the full framing.
pub const EVIDENCE_DOMAIN: &[u8] = b"federated-core/crosscheck/evidence/v1";
/// Template name of the deterministic cross-check workflow.
pub const TEMPLATE_NAME: &str = "crosscheck.multi_source";
/// Payload kind carried by cross-check flow instances.
pub const PAYLOAD_KIND: &str = "research.crosscheck";
/// Member identity of the deterministic cross-check service. It operates the
/// AI review stages as the AI worker and approves the final aggregation
/// stage with its deterministic aggregation signature.
pub const CROSSCHECK_SERVICE: &str = "crosscheck";
/// Purpose recorded on every cross-check review request.
pub const REVIEW_PURPOSE: &str = "crosscheck.evidence";
/// Name of the final deterministic aggregation stage.
pub const AGGREGATE_STAGE: &str = "crosscheck.aggregate";
/// Maximum number of sources per cross-check workflow. Together with the
/// aggregation stage this fills flows' 16-stage template limit.
pub const MAX_SOURCES: usize = 15;
/// Output budget for a single source review.
pub const REVIEW_MAX_TOKENS: u32 = 2048;

const REASON_PROVIDER: &str = "provider request failed";
const REASON_MALFORMED: &str = "invalid AI review output";
const REASON_TRUNCATED: &str = "provider output truncated";

/// An empirical claim submitted for cross-checking.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub claim_id: String,
    pub statement: String,
    pub artifact: Option<ArtifactId>,
}
/// The kind of independent evidence a [`Source`] carries.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Dataset,
    Literature,
    ReproductionLog,
}
impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dataset => "dataset",
            Self::Literature => "literature",
            Self::ReproductionLog => "reproduction_log",
        }
    }
}
/// An independent evidence input: a dataset, a piece of prior literature, or
/// a reproduction log cited against a [`Claim`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub source_id: String,
    pub kind: SourceKind,
    pub reference: String,
    pub excerpt: String,
}
/// Whether an independent source supports, contradicts, or is inconclusive
/// about a claim; see the crate documentation for the `flows::AiDecision`
/// mapping.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Supports,
    Contradicts,
    Inconclusive,
}
impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Supports => "supports",
            Self::Contradicts => "contradicts",
            Self::Inconclusive => "inconclusive",
        }
    }
}
impl From<AiDecision> for Verdict {
    fn from(decision: AiDecision) -> Self {
        match decision {
            AiDecision::Approve => Self::Supports,
            AiDecision::Reject => Self::Contradicts,
            AiDecision::ChangesRequested => Self::Inconclusive,
        }
    }
}
/// The auditable verdict for one source, including the digest of the raw
/// rationale (the exact review output bytes, or the recorded reason when no
/// valid review exists).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceVerdict {
    pub source_id: String,
    pub decision: Verdict,
    pub rationale_digest: String,
    /// Why the verdict is inconclusive without a valid review: a gateway or
    /// provider failure, malformed model output, or truncation. `None` when
    /// a valid review decided the verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}
/// A pair of sources with opposing decisions: `support` corroborates the
/// claim while `contradict` contradicts it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Conflict {
    pub support: String,
    pub contradict: String,
}
/// The deterministic aggregation outcome over all source verdicts.
/// `Conflicted` maps to the research layer's `uncertain` state and requires
/// an explicit authorized resolve action upstream.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CrossCheckOutcome {
    /// At least one source supports and none contradict.
    Corroborated,
    /// At least one source supports and at least one contradicts.
    Conflicted,
    /// Otherwise: no supporting source, or only inconclusive sources.
    Insufficient,
}
/// Auditable evidence report over one claim; identical inputs produce
/// identical reports, committed to by [`EvidenceReport::evidence_digest`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvidenceReport {
    pub claim_id: String,
    pub verdicts: Vec<SourceVerdict>,
    pub conflicts: Vec<Conflict>,
    pub outcome: CrossCheckOutcome,
    pub evidence_digest: String,
}

/// Builds the deterministic cross-check workflow for `source_kinds`: one AI
/// review stage per source, named `crosscheck.review.{kind}.{index}`, plus
/// the final deterministic `crosscheck.aggregate` stage. Fails with
/// [`Error::Denied`] when no source is given, more than [`MAX_SOURCES`] are
/// given, or a name is not a valid identifier.
pub fn template(model: &str, source_kinds: &[SourceKind]) -> Result<Template> {
    if source_kinds.is_empty() || source_kinds.len() > MAX_SOURCES {
        return Err(Error::Denied);
    }
    protocol::validate_identifier(model)?;
    let mut stages = Vec::with_capacity(source_kinds.len() + 1);
    for (index, kind) in source_kinds.iter().enumerate() {
        let name = format!("crosscheck.review.{}.{}", kind.as_str(), index);
        protocol::validate_identifier(&name)?;
        stages.push(Stage {
            name,
            approver: Approver::Ai {
                mode: AiMode::Review,
                worker: CROSSCHECK_SERVICE.into(),
                model: model.to_owned(),
                purpose: REVIEW_PURPOSE.into(),
                privacy: Privacy::Public,
                max_tokens: REVIEW_MAX_TOKENS,
            },
            timeout_ms: None,
            on_timeout: TimeoutPolicy::Reject,
        });
    }
    stages.push(Stage {
        name: AGGREGATE_STAGE.into(),
        approver: Approver::Member {
            member: CROSSCHECK_SERVICE.into(),
        },
        timeout_ms: None,
        on_timeout: TimeoutPolicy::Reject,
    });
    Ok(Template {
        name: TEMPLATE_NAME.into(),
        stages,
        payload_kinds: [PAYLOAD_KIND.into()].into(),
    })
}

fn frame(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// The deterministic per-source judgment plus the rationale bytes committed
/// to by the verdict digest.
struct Judgment {
    verdict: SourceVerdict,
    rationale: Vec<u8>,
}

fn evidence_digest(claim: &Claim, judgments: &[Judgment]) -> Result<String> {
    let mut hasher = Sha256::new();
    hasher.update(EVIDENCE_DOMAIN);
    frame(&mut hasher, claim.claim_id.as_bytes());
    frame(&mut hasher, claim.statement.as_bytes());
    let artifact = claim
        .artifact
        .as_ref()
        .map(|id| id.0.as_str())
        .unwrap_or_default();
    frame(&mut hasher, artifact.as_bytes());
    for judgment in judgments {
        frame(&mut hasher, judgment.verdict.source_id.as_bytes());
        frame(&mut hasher, judgment.verdict.decision.as_str().as_bytes());
        frame(&mut hasher, &judgment.rationale);
    }
    Ok(protocol::research::merkle::hex(hasher.finalize()))
}

/// Deterministic aggregation over per-source judgments: builds the conflict
/// pairs, derives the outcome, and commits to the framed evidence encoding.
fn aggregate(claim: &Claim, judgments: Vec<Judgment>) -> Result<EvidenceReport> {
    let supports = judgments
        .iter()
        .filter(|j| j.verdict.decision == Verdict::Supports)
        .count();
    let contradicts = judgments
        .iter()
        .filter(|j| j.verdict.decision == Verdict::Contradicts)
        .count();
    let outcome = match (supports == 0, contradicts == 0) {
        (false, true) => CrossCheckOutcome::Corroborated,
        (false, false) => CrossCheckOutcome::Conflicted,
        (true, _) => CrossCheckOutcome::Insufficient,
    };
    let mut conflicts = Vec::new();
    for judgment in &judgments {
        if judgment.verdict.decision != Verdict::Supports {
            continue;
        }
        for opposing in &judgments {
            if opposing.verdict.decision == Verdict::Contradicts {
                conflicts.push(Conflict {
                    support: judgment.verdict.source_id.clone(),
                    contradict: opposing.verdict.source_id.clone(),
                });
            }
        }
    }
    let evidence_digest = evidence_digest(claim, &judgments)?;
    Ok(EvidenceReport {
        claim_id: claim.claim_id.clone(),
        verdicts: judgments.into_iter().map(|j| j.verdict).collect(),
        conflicts,
        outcome,
        evidence_digest,
    })
}

/// AI multi-source cross-checker: issues one flows review job per source
/// through the provider gateway and aggregates the verdicts
/// deterministically. Never retries inside one report; see the crate
/// documentation for the failure policy.
pub struct CrossChecker {
    pub gateway: Gateway,
    pub model: String,
}
impl CrossChecker {
    /// Fails with [`Error::NotFound`] when the gateway has no provider for
    /// `model`.
    pub fn new(gateway: Gateway, model: String) -> Result<Self> {
        if !gateway.supports(&model) {
            return Err(Error::NotFound);
        }
        Ok(Self { gateway, model })
    }
    /// Cross-checks `claim` against every `source`, in order, producing the
    /// deterministic [`EvidenceReport`]. Gateway or provider failures and
    /// malformed or truncated model output mark the affected source
    /// inconclusive with a recorded reason; they never abort the report and
    /// are never retried here.
    pub async fn cross_check(&self, claim: &Claim, sources: &[Source]) -> Result<EvidenceReport> {
        let mut judgments = Vec::with_capacity(sources.len());
        for source in sources {
            judgments.push(self.review(claim, source).await);
        }
        aggregate(claim, judgments)
    }
    async fn review(&self, claim: &Claim, source: &Source) -> Judgment {
        let request = LlmRequest {
            required_capabilities: BTreeSet::new(),
            attachments: Vec::new(),
            model: self.model.clone(),
            messages: Vec::new(),
            context: Some(review_context(claim, source)),
            stream: false,
            max_tokens: REVIEW_MAX_TOKENS,
            purpose: REVIEW_PURPOSE.into(),
            privacy: Privacy::Public,
        };
        let (decision, rationale, reason) = match self.gateway.complete(request).await {
            Err(_) => (
                Verdict::Inconclusive,
                REASON_PROVIDER.as_bytes().to_vec(),
                Some(REASON_PROVIDER.into()),
            ),
            Ok(completion) if completion.truncated => (
                Verdict::Inconclusive,
                REASON_TRUNCATED.as_bytes().to_vec(),
                Some(REASON_TRUNCATED.into()),
            ),
            Ok(completion) => {
                match flows::validate_ai_output(AiMode::Review, completion.content.as_bytes()) {
                    Ok(Some(review)) => (
                        Verdict::from(review.decision),
                        completion.content.into_bytes(),
                        None,
                    ),
                    Ok(None) | Err(_) => (
                        Verdict::Inconclusive,
                        REASON_MALFORMED.as_bytes().to_vec(),
                        Some(REASON_MALFORMED.into()),
                    ),
                }
            }
        };
        let rationale_digest = protocol::digest(&rationale);
        Judgment {
            verdict: SourceVerdict {
                source_id: source.source_id.clone(),
                decision,
                rationale_digest,
                reason,
            },
            rationale,
        }
    }
}

fn review_context(claim: &Claim, source: &Source) -> String {
    let artifact = claim
        .artifact
        .as_ref()
        .map(|id| format!(" (artifact {})", id.0))
        .unwrap_or_default();
    format!(
        "Cross-check one empirical research claim against one independent evidence source.\n\
         Claim {claim_id}{artifact}: {statement}\n\
         Source kind: {kind}\n\
         Source reference: {reference}\n\
         Source excerpt:\n{excerpt}\n\
         Judge from the cited material only whether the source supports the claim \
         (decision \"approve\"), contradicts the claim (decision \"reject\" with the \
         contradicting evidence as issues), or cannot decide because the excerpt is \
         insufficient, ambiguous, or unrelated (decision \"changes_requested\" with the \
         gap as issues).",
        claim_id = claim.claim_id,
        statement = claim.statement,
        kind = source.kind.as_str(),
        reference = source.reference,
        excerpt = source.excerpt,
    )
}

#[cfg(test)]
mod tests;
