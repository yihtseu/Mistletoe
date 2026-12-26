#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Read-only research artifact index and public verification badges.
//!
//! Phase 4a maintains an external read-only [`Index`] rebuilt from
//! [`state::research::ResearchState`] snapshots, so either polling or an
//! event subscription can drive it: every refresh replaces the artifact
//! views with the deterministic projection of the latest snapshot. The
//! index serves problem-domain lookup by [`ArtifactKind`] plus caller-side
//! tag conventions ([`Query`]), dependency lineage, and the verifier
//! consensus matrix. Phase 4b renders deterministic public badges ([`Badge`],
//! [`badge_svg`]) and exposes everything through a read-only [`router`].
mod badge;
mod server;

pub use badge::{Badge, badge_svg};
pub use server::router;

use serde::Deserialize;
use state::research::{
    Adjudication, ArtifactId, ArtifactKind, ArtifactRecord, Attribution, Consensus,
    ResearchArtifact, ResearchState, VerificationReceipt, VerificationStatus, VerifierId,
    VerifierProfile,
};
use std::collections::{BTreeMap, BTreeSet};

/// Index lookup failures; the index never mutates research state.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("unknown artifact id: {0:?}")]
    NotFound(ArtifactId),
}
pub type Result<T> = std::result::Result<T, Error>;

/// Free-form read filter over the index. Filters combine conjunctively;
/// `None` fields match everything. `dependency_of` keeps artifacts listed as
/// a direct dependency of the given artifact; `depends_on` keeps artifacts
/// that directly depend on it. Transitive closure queries use
/// [`Index::lineage`].
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub kind: Option<ArtifactKind>,
    pub consensus: Option<Consensus>,
    pub dependency_of: Option<ArtifactId>,
    pub depends_on: Option<ArtifactId>,
}

/// Deterministic read-only projection of one [`ArtifactRecord`].
#[derive(Clone, Debug, serde::Serialize, PartialEq, Eq)]
pub struct ArtifactView {
    pub artifact: ResearchArtifact,
    /// One receipt per distinct verifier, keyed by verifier id.
    pub receipts: BTreeMap<VerifierId, VerificationReceipt>,
    pub consensus: Consensus,
    pub resolution: Option<Adjudication>,
    /// Authorship disclosure; `None` while the author stays anonymous.
    pub attribution: Option<Attribution>,
}

impl ArtifactView {
    fn from_record(record: &ArtifactRecord) -> Self {
        ArtifactView {
            artifact: record.artifact.clone(),
            receipts: record.receipts.clone(),
            consensus: record.consensus,
            resolution: record.resolution.clone(),
            attribution: record.attribution.clone(),
        }
    }
}

/// In-memory read-only index over the artifact registry, derived from
/// [`ResearchState`] snapshots. Rebuilt views are keyed by artifact id, so
/// the index always equals the deterministic projection of the last applied
/// snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Index {
    artifacts: BTreeMap<ArtifactId, ArtifactView>,
    by_kind: BTreeMap<ArtifactKind, BTreeSet<ArtifactId>>,
}

impl Index {
    /// Build a fresh index projecting `snapshot`.
    pub fn from_snapshot(snapshot: &ResearchState) -> Self {
        let mut index = Self::default();
        index.apply_snapshot(snapshot);
        index
    }

    /// Replace every artifact view with the projection of `snapshot`.
    /// Derived lookups are rebuilt, so removed artifacts and changed
    /// receipts, consensus, and attribution disappear deterministically.
    pub fn apply_snapshot(&mut self, snapshot: &ResearchState) {
        self.artifacts = snapshot
            .artifacts
            .iter()
            .map(|(id, record)| (id.clone(), ArtifactView::from_record(record)))
            .collect();
        self.by_kind.clear();
        for (id, view) in &self.artifacts {
            self.by_kind
                .entry(view.artifact.kind)
                .or_default()
                .insert(id.clone());
        }
    }

    /// Number of indexed artifacts.
    pub fn len(&self) -> usize {
        self.artifacts.len()
    }

    /// Whether the index contains no artifacts.
    pub fn is_empty(&self) -> bool {
        self.artifacts.is_empty()
    }

    /// Read-only view of one artifact.
    pub fn view(&self, id: &ArtifactId) -> Result<&ArtifactView> {
        self.artifacts
            .get(id)
            .ok_or_else(|| Error::NotFound(id.clone()))
    }

    /// Problem-domain lookup: ids of one [`ArtifactKind`], sorted.
    pub fn by_kind(&self, kind: ArtifactKind) -> BTreeSet<ArtifactId> {
        self.by_kind.get(&kind).cloned().unwrap_or_default()
    }

    /// Free-form filter over the index; results are sorted by artifact id.
    pub fn query(&self, filter: &Query) -> Vec<ArtifactView> {
        self.artifacts
            .values()
            .filter(|view| filter.kind.is_none_or(|kind| view.artifact.kind == kind))
            .filter(|view| {
                filter
                    .consensus
                    .is_none_or(|consensus| view.consensus == consensus)
            })
            .filter(|view| {
                filter.dependency_of.as_ref().is_none_or(|root| {
                    self.artifacts.get(root).is_some_and(|root_view| {
                        root_view
                            .artifact
                            .dependencies
                            .contains(&view.artifact.artifact_id)
                    })
                })
            })
            .filter(|view| {
                filter
                    .depends_on
                    .as_ref()
                    .is_none_or(|dependency| view.artifact.dependencies.contains(dependency))
            })
            .cloned()
            .collect()
    }

    /// Transitive dependency closure of `id` in topological order: every
    /// ancestor appears before its descendants and `id` itself is last.
    /// Returns [`Error::NotFound`] for unknown ids. The state machine
    /// enforces a DAG, but traversal is still bounded by a visited set so
    /// cyclic input terminates instead of looping.
    pub fn lineage(&self, id: &ArtifactId) -> Result<Vec<ArtifactId>> {
        if !self.artifacts.contains_key(id) {
            return Err(Error::NotFound(id.clone()));
        }
        let mut visited = BTreeSet::new();
        let mut ordered = Vec::new();
        // Iterative post-order DFS; the `expanded` flag emits a node after
        // all of its dependencies.
        let mut stack: Vec<(ArtifactId, bool)> = vec![(id.clone(), false)];
        while let Some((node, expanded)) = stack.pop() {
            if expanded {
                ordered.push(node);
                continue;
            }
            if !visited.insert(node.clone()) {
                continue;
            }
            stack.push((node.clone(), true));
            let mut dependencies: Vec<&ArtifactId> = self
                .artifacts
                .get(&node)
                .map(|view| view.artifact.dependencies.iter().collect())
                .unwrap_or_default();
            dependencies.sort();
            // The stack is LIFO: push descending so the smallest dependency
            // is visited first, keeping output order deterministic.
            for dependency in dependencies.into_iter().rev() {
                if self.artifacts.contains_key(dependency) {
                    stack.push((dependency.clone(), false));
                }
            }
        }
        Ok(ordered)
    }

    /// Consensus matrix of `id`: one `(verifier profile, status)` row per
    /// receipt, sorted by verifier id.
    pub fn consensus_matrix(
        &self,
        id: &ArtifactId,
    ) -> Result<Vec<(VerifierProfile, VerificationStatus)>> {
        let view = self.view(id)?;
        Ok(view
            .receipts
            .values()
            .map(|receipt| (receipt.verifier_profile.clone(), receipt.status))
            .collect())
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    use state::research::{
        ArtifactId, ArtifactKind, ArtifactRecord, Attribution, Consensus, ResearchArtifact,
        ResearchState, VerificationReceipt, VerificationStatus, VerifierId, VerifierProfile,
    };
    use std::collections::BTreeMap;

    pub(crate) fn digest(seed: &str) -> String {
        protocol::digest(seed.as_bytes())
    }

    pub(crate) fn artifact(
        id: &str,
        kind: ArtifactKind,
        dependencies: Vec<ArtifactId>,
    ) -> ResearchArtifact {
        ResearchArtifact {
            artifact_id: ArtifactId(id.into()),
            content_digest: digest(&format!("content-{id}")),
            kind,
            dependencies,
            author_commitment: digest(&format!("author-{id}")),
        }
    }

    pub(crate) fn receipt(
        artifact_id: &ArtifactId,
        verifier: &str,
        toolchain_name: &str,
        toolchain_version: &str,
        status: VerificationStatus,
    ) -> VerificationReceipt {
        VerificationReceipt {
            subject: Box::new(protocol::research::VerificationSubject {
                task_digest: digest("task"),
                result_digest: digest("result"),
                specification_digest: digest("spec"),
                policy_digest: digest("policy"),
            }),
            artifact_id: artifact_id.clone(),
            verifier_profile: VerifierProfile {
                organization: verifier.into(),
                check: protocol::research::CheckKind::FormalProof,
                verifier_id: VerifierId(verifier.into()),
                toolchain_name: toolchain_name.into(),
                toolchain_version: toolchain_version.into(),
                environment_digest: digest(&format!("env-{verifier}-{toolchain_version}")),
            },
            status,
            evidence_digest: digest(&format!("evidence-{verifier}-{toolchain_version}")),
            executor_public_key: vec![0; protocol::ML_DSA_65_PUBLIC_KEY_BYTES],
            executor_signature: vec![0; protocol::ML_DSA_65_SIGNATURE_BYTES],
        }
    }

    pub(crate) fn record(
        artifact: ResearchArtifact,
        receipts: Vec<VerificationReceipt>,
        consensus: Consensus,
        attribution: Option<Attribution>,
    ) -> ArtifactRecord {
        ArtifactRecord {
            receipts: receipts
                .into_iter()
                .map(|receipt| (receipt.verifier_profile.verifier_id.clone(), receipt))
                .collect::<BTreeMap<_, _>>(),
            artifact,
            registrant: "test-member".into(),
            consensus,
            resolution: None,
            attribution,
        }
    }

    pub(crate) fn state(records: Vec<ArtifactRecord>) -> ResearchState {
        ResearchState {
            artifacts: records
                .into_iter()
                .map(|record| (record.artifact.artifact_id.clone(), record))
                .collect(),
            ..ResearchState::default()
        }
    }

    /// Five artifacts across every kind: a spec, a proof verified by two
    /// independent Lean toolchains, an unverified code module, a disclosed
    /// verified dataset, and an experiment with a Verified/Failed conflict.
    pub(crate) fn sample_state() -> ResearchState {
        let spec_id = ArtifactId("spec-geometry".into());
        let proof_id = ArtifactId("proof-pythagoras".into());
        let code_id = ArtifactId("code-solver".into());
        let dataset_id = ArtifactId("dataset-samples".into());
        let experiment_id = ArtifactId("experiment-replication".into());
        state(vec![
            record(
                artifact("spec-geometry", ArtifactKind::FormalSpec, vec![]),
                vec![],
                Consensus::Unverified,
                None,
            ),
            record(
                artifact(
                    "proof-pythagoras",
                    ArtifactKind::ProofModule,
                    vec![spec_id.clone()],
                ),
                vec![
                    receipt(
                        &proof_id,
                        "verifier-lean-a",
                        "lean",
                        "4.35.0",
                        VerificationStatus::Verified,
                    ),
                    receipt(
                        &proof_id,
                        "verifier-lean-b",
                        "lean",
                        "4.36.0",
                        VerificationStatus::Verified,
                    ),
                ],
                Consensus::Verified,
                None,
            ),
            record(
                artifact("code-solver", ArtifactKind::CodeModule, vec![spec_id]),
                vec![],
                Consensus::Unverified,
                None,
            ),
            record(
                artifact("dataset-samples", ArtifactKind::Dataset, vec![]),
                vec![receipt(
                    &dataset_id,
                    "verifier-data",
                    "sandboxed-python",
                    "3.11.9",
                    VerificationStatus::Verified,
                )],
                Consensus::Verified,
                Some(Attribution {
                    author: "dr-kim".into(),
                    revision: 3,
                }),
            ),
            record(
                artifact(
                    "experiment-replication",
                    ArtifactKind::Experiment,
                    vec![dataset_id, code_id],
                ),
                vec![
                    receipt(
                        &experiment_id,
                        "repro-runner",
                        "gcc",
                        "13.2.0",
                        VerificationStatus::Verified,
                    ),
                    receipt(
                        &experiment_id,
                        "independent-audit",
                        "clang",
                        "17.0.6",
                        VerificationStatus::Failed,
                    ),
                ],
                Consensus::Uncertain,
                None,
            ),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures;
    use super::{Error, Index, Query};
    use state::research::{ArtifactId, ArtifactKind, Consensus, VerificationStatus, VerifierId};
    use std::collections::BTreeSet;

    fn id(value: &str) -> ArtifactId {
        ArtifactId(value.into())
    }

    fn verifier(value: &str) -> VerifierId {
        VerifierId(value.into())
    }

    #[test]
    fn from_snapshot_indexes_artifacts_across_kinds() {
        let index = Index::from_snapshot(&fixtures::sample_state());
        assert_eq!(index.len(), 5);
        assert!(!index.is_empty());
        for kind in [
            ArtifactKind::FormalSpec,
            ArtifactKind::ProofModule,
            ArtifactKind::CodeModule,
            ArtifactKind::Dataset,
            ArtifactKind::Experiment,
        ] {
            assert_eq!(
                index.by_kind(kind).len(),
                1,
                "one artifact per kind: {kind:?}"
            );
        }
        assert_eq!(
            index.by_kind(ArtifactKind::ProofModule),
            BTreeSet::from([id("proof-pythagoras")])
        );
    }

    #[test]
    fn query_filters_by_kind_and_consensus_sorted_by_id() {
        let index = Index::from_snapshot(&fixtures::sample_state());
        let proofs = index.query(&Query {
            kind: Some(ArtifactKind::ProofModule),
            ..Query::default()
        });
        assert_eq!(proofs.len(), 1);
        assert_eq!(proofs[0].artifact.artifact_id, id("proof-pythagoras"));

        let verified = index.query(&Query {
            consensus: Some(Consensus::Verified),
            ..Query::default()
        });
        let verified_ids: Vec<ArtifactId> = verified
            .iter()
            .map(|view| view.artifact.artifact_id.clone())
            .collect();
        assert_eq!(
            verified_ids,
            vec![id("dataset-samples"), id("proof-pythagoras")]
        );

        let proof_and_verified = index.query(&Query {
            kind: Some(ArtifactKind::ProofModule),
            consensus: Some(Consensus::Verified),
            ..Query::default()
        });
        assert_eq!(proof_and_verified.len(), 1);
        let nothing = index.query(&Query {
            kind: Some(ArtifactKind::Dataset),
            consensus: Some(Consensus::Uncertain),
            ..Query::default()
        });
        assert!(nothing.is_empty());
        assert_eq!(index.query(&Query::default()).len(), 5);
    }

    #[test]
    fn query_filters_by_dependency_direction() {
        let index = Index::from_snapshot(&fixtures::sample_state());
        let dependencies = index.query(&Query {
            dependency_of: Some(id("experiment-replication")),
            ..Query::default()
        });
        let dependency_ids: Vec<ArtifactId> = dependencies
            .iter()
            .map(|view| view.artifact.artifact_id.clone())
            .collect();
        assert_eq!(
            dependency_ids,
            vec![id("code-solver"), id("dataset-samples")]
        );

        let dependents = index.query(&Query {
            depends_on: Some(id("spec-geometry")),
            ..Query::default()
        });
        let dependent_ids: Vec<ArtifactId> = dependents
            .iter()
            .map(|view| view.artifact.artifact_id.clone())
            .collect();
        assert_eq!(
            dependent_ids,
            vec![id("code-solver"), id("proof-pythagoras")]
        );
    }

    #[test]
    fn apply_snapshot_replaces_views_deterministically() {
        let mut state = fixtures::sample_state();
        let mut index = Index::from_snapshot(&state);
        assert_eq!(index.len(), 5);

        let proof_extra_id = id("proof-extra");
        state.artifacts.insert(
            proof_extra_id.clone(),
            fixtures::record(
                fixtures::artifact(
                    "proof-extra",
                    ArtifactKind::ProofModule,
                    vec![id("spec-geometry")],
                ),
                vec![],
                Consensus::Unverified,
                None,
            ),
        );
        state.artifacts.remove(&id("experiment-replication"));
        let code_id = id("code-solver");
        let record = state.artifacts.get_mut(&code_id).expect("code record");
        let receipt = fixtures::receipt(
            &code_id,
            "verifier-rebuild",
            "rustc",
            "1.85.0",
            VerificationStatus::Verified,
        );
        record
            .receipts
            .insert(receipt.verifier_profile.verifier_id.clone(), receipt);
        record.consensus = Consensus::Verified;

        index.apply_snapshot(&state);
        assert_eq!(index.len(), 5);
        assert!(index.view(&proof_extra_id).is_ok());
        assert_eq!(
            index.by_kind(ArtifactKind::ProofModule),
            BTreeSet::from([id("proof-pythagoras"), proof_extra_id])
        );
        assert!(matches!(
            index.view(&id("experiment-replication")),
            Err(Error::NotFound(_))
        ));
        assert_eq!(index.by_kind(ArtifactKind::Experiment), BTreeSet::new());
        let code_view = index.view(&code_id).expect("code view");
        assert_eq!(code_view.consensus, Consensus::Verified);
        assert_eq!(code_view.receipts.len(), 1);
    }

    #[test]
    fn lineage_returns_ancestors_before_descendants() {
        let state = fixtures::state(vec![
            fixtures::record(
                fixtures::artifact("root", ArtifactKind::FormalSpec, vec![]),
                vec![],
                Consensus::Unverified,
                None,
            ),
            fixtures::record(
                fixtures::artifact("left", ArtifactKind::ProofModule, vec![id("root")]),
                vec![],
                Consensus::Unverified,
                None,
            ),
            fixtures::record(
                fixtures::artifact("right", ArtifactKind::Dataset, vec![id("root")]),
                vec![],
                Consensus::Unverified,
                None,
            ),
            fixtures::record(
                fixtures::artifact(
                    "top",
                    ArtifactKind::Experiment,
                    vec![id("left"), id("right")],
                ),
                vec![],
                Consensus::Unverified,
                None,
            ),
        ]);
        let index = Index::from_snapshot(&state);
        assert_eq!(
            index.lineage(&id("top")).expect("top lineage"),
            vec![id("root"), id("left"), id("right"), id("top")]
        );
        assert_eq!(
            index.lineage(&id("root")).expect("root lineage"),
            vec![id("root")]
        );
    }

    #[test]
    fn lineage_rejects_unknown_artifacts() {
        let index = Index::from_snapshot(&fixtures::sample_state());
        assert!(matches!(
            index.lineage(&id("missing")),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn consensus_matrix_lists_distinct_profiles_sorted_by_verifier_id() {
        let index = Index::from_snapshot(&fixtures::sample_state());
        let matrix = index
            .consensus_matrix(&id("experiment-replication"))
            .expect("matrix");
        assert_eq!(matrix.len(), 2);
        assert_eq!(matrix[0].0.verifier_id, verifier("independent-audit"));
        assert_eq!(matrix[0].1, VerificationStatus::Failed);
        assert_eq!(matrix[0].0.toolchain_name, "clang");
        assert_eq!(matrix[1].0.verifier_id, verifier("repro-runner"));
        assert_eq!(matrix[1].1, VerificationStatus::Verified);
        assert_eq!(matrix[1].0.toolchain_name, "gcc");
        assert_ne!(matrix[0].0, matrix[1].0);
        assert!(matches!(
            index.consensus_matrix(&id("missing")),
            Err(Error::NotFound(_))
        ));
    }
}
