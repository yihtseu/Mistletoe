//! Deterministic research artifact registry, dependency-DAG validation, and
//! multi-verifier receipt consensus.
use crate::{Context, Domain, Error, Result};
pub use protocol::research::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Research domain marker; the core owns identity, revision and approvals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Research;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResearchState {
    pub artifacts: BTreeMap<ArtifactId, ArtifactRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactRecord {
    pub artifact: ResearchArtifact,
    /// One receipt per distinct verifier, keyed by verifier id so a verifier
    /// cannot file two reports for the same artifact.
    pub receipts: BTreeMap<VerifierId, VerificationReceipt>,
    pub consensus: Consensus,
    /// Terminal governance adjudication of an `Uncertain` consensus. Once
    /// present, the record is sealed: further receipts are rejected and a new
    /// artifact version must be registered for re-verification.
    pub resolution: Option<Adjudication>,
    /// On-demand identity disclosure: present once the author opens the
    /// artifact's authorship commitment through [`Action::ClaimAuthorship`].
    pub attribution: Option<Attribution>,
}

/// Recorded authorship disclosure binding an artifact to its claiming member.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Attribution {
    pub author: String,
    pub revision: u64,
}

pub const MAX_ADJUDICATION_NOTE_BYTES: usize = 1024;

/// Authorized adjudication note sealing an `Uncertain` consensus. The note is
/// signed by the acting admin through the enclosing signed journal command.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Adjudication {
    pub author: String,
    pub note: String,
    pub revision: u64,
}

/// Aggregated verification consensus for an artifact. The derivation is
/// explicit: no receipts yields `Unverified`; receipts that all report one
/// status yield that status; any mixture of statuses (for example
/// `Verified` vs `Failed` from two authorized verifiers) yields `Uncertain`,
/// which stays visible until an authorized follow-up action resolves it.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Consensus {
    Unverified,
    Verified,
    Failed,
    Uncertain,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Register {
        artifact: ResearchArtifact,
    },
    RecordReceipt {
        receipt: VerificationReceipt,
    },
    /// Governance resolution of an `Uncertain` consensus. `status` is the
    /// terminal adjudicated status (`Verified` or `Failed`); `note` is the
    /// signed adjudication rationale recorded for audit.
    Resolve {
        artifact: ArtifactId,
        status: VerificationStatus,
        note: String,
    },
    /// Selective disclosure of authorship: the acting member opens the
    /// artifact's `author_commitment` by revealing their secret nonce (see
    /// `protocol::research::attribution`). Registration stays anonymous until
    /// the author chooses to claim.
    ClaimAuthorship {
        artifact: ArtifactId,
        nonce: String,
    },
}

/// Consensus derivation over an artifact's receipts; see [`Consensus`].
fn consensus(receipts: &BTreeMap<VerifierId, VerificationReceipt>) -> Consensus {
    let mut statuses = BTreeSet::new();
    for receipt in receipts.values() {
        statuses.insert(receipt.status);
    }
    match statuses.len() {
        0 => Consensus::Unverified,
        1 => match statuses.iter().next() {
            Some(VerificationStatus::Verified) => Consensus::Verified,
            Some(VerificationStatus::Failed) => Consensus::Failed,
            _ => Consensus::Uncertain,
        },
        _ => Consensus::Uncertain,
    }
}

/// Whether registering `artifact_id` with `dependencies` would close a cycle.
/// Registration requires every dependency to be registered already and the
/// schema validation rejects self-dependencies, so valid transitions append
/// artifacts in topological order and never satisfy this guard; it stays so
/// the acyclic invariant is enforced explicitly rather than by construction.
fn would_cycle(
    state: &ResearchState,
    artifact_id: &ArtifactId,
    dependencies: &[ArtifactId],
) -> bool {
    let mut visited = BTreeSet::new();
    let mut pending: Vec<&ArtifactId> = dependencies.iter().collect();
    while let Some(current) = pending.pop() {
        if current == artifact_id {
            return true;
        }
        if !visited.insert(current.clone()) {
            continue;
        }
        if let Some(record) = state.artifacts.get(current) {
            pending.extend(record.artifact.dependencies.iter());
        }
    }
    false
}

impl Domain for Research {
    type State = ResearchState;
    type Action = Action;

    fn transition(state: &mut ResearchState, ctx: &Context<'_>, action: Action) -> Result<()> {
        match action {
            Action::Register { artifact } => {
                // Any authenticated member may register; authorship stays
                // hidden behind the commitment until a later claim.
                ctx.member()?;
                artifact.validate()?;
                let id = artifact.artifact_id.clone();
                if state.artifacts.contains_key(&id) {
                    return Err(Error::Conflict);
                }
                for dependency in &artifact.dependencies {
                    if !state.artifacts.contains_key(dependency) {
                        return Err(Error::NotFound);
                    }
                }
                if would_cycle(state, &id, &artifact.dependencies) {
                    return Err(Error::Conflict);
                }
                state.artifacts.insert(
                    id,
                    ArtifactRecord {
                        artifact,
                        receipts: BTreeMap::new(),
                        consensus: Consensus::Unverified,
                        resolution: None,
                        attribution: None,
                    },
                );
            }
            Action::RecordReceipt { receipt } => {
                // A receipt is authorized when the submitter is the member
                // whose id matches the receipt's verifier id, so independent
                // verifiers are distinct members and one cannot report for
                // another.
                let (member, _) = ctx.member()?;
                receipt.validate()?;
                if member != receipt.verifier_profile.verifier_id.0 {
                    return Err(Error::Denied);
                }
                let record = state
                    .artifacts
                    .get_mut(&receipt.artifact_id)
                    .ok_or(Error::NotFound)?;
                let verifier = receipt.verifier_profile.verifier_id.clone();
                if record.resolution.is_some() {
                    return Err(Error::Conflict);
                }
                if record.receipts.contains_key(&verifier) {
                    return Err(Error::Conflict);
                }
                record.receipts.insert(verifier, receipt);
                record.consensus = consensus(&record.receipts);
            }
            Action::Resolve {
                artifact,
                status,
                note,
            } => {
                // Adjudication is a governance act: only an admin resolves an
                // Uncertain consensus, and the signed command carrying this
                // action is the note's signature.
                ctx.member()?;
                if !ctx.core.admins.contains(ctx.actor) {
                    return Err(Error::Denied);
                }
                artifact.validate()?;
                if status == VerificationStatus::Uncertain {
                    return Err(Error::protocol(
                        "resolution must reach a terminal verified or failed status",
                    ));
                }
                if note.is_empty()
                    || note.len() > MAX_ADJUDICATION_NOTE_BYTES
                    || note.chars().any(char::is_control)
                {
                    return Err(Error::protocol(
                        "adjudication note must be printable and bounded",
                    ));
                }
                let record = state.artifacts.get_mut(&artifact).ok_or(Error::NotFound)?;
                if record.consensus != Consensus::Uncertain || record.resolution.is_some() {
                    return Err(Error::Conflict);
                }
                record.consensus = match status {
                    VerificationStatus::Verified => Consensus::Verified,
                    VerificationStatus::Failed => Consensus::Failed,
                    VerificationStatus::Uncertain => return Err(Error::Denied),
                };
                record.resolution = Some(Adjudication {
                    author: ctx.actor.to_string(),
                    note,
                    revision: ctx.revision,
                });
            }
            Action::ClaimAuthorship { artifact, nonce } => {
                ctx.member()?;
                artifact.validate()?;
                attribution::validate_nonce(&nonce)?;
                let record = state.artifacts.get(&artifact).ok_or(Error::NotFound)?;
                if record.attribution.is_some() {
                    return Err(Error::Conflict);
                }
                if !attribution::opens(
                    &record.artifact.author_commitment,
                    ctx.actor,
                    &nonce,
                    &record.artifact.artifact_id.0,
                    &record.artifact.content_digest,
                ) {
                    return Err(Error::Denied);
                }
                let attribution = Attribution {
                    author: ctx.actor.to_string(),
                    revision: ctx.revision,
                };
                state
                    .artifacts
                    .get_mut(&artifact)
                    .ok_or(Error::NotFound)?
                    .attribution = Some(attribution);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CoreView, governance::Member};
    use std::collections::BTreeSet;

    fn digest(seed: &str) -> String {
        protocol::digest(seed.as_bytes())
    }

    fn artifact(id: &str, dependencies: Vec<ArtifactId>) -> ResearchArtifact {
        ResearchArtifact {
            artifact_id: ArtifactId(id.into()),
            content_digest: digest(&format!("content-{id}")),
            kind: ArtifactKind::ProofModule,
            dependencies,
            author_commitment: digest(&format!("author-{id}")),
        }
    }

    fn receipt(
        artifact_id: &ArtifactId,
        verifier: &str,
        status: VerificationStatus,
    ) -> VerificationReceipt {
        VerificationReceipt {
            artifact_id: artifact_id.clone(),
            verifier_profile: VerifierProfile {
                verifier_id: VerifierId(verifier.into()),
                toolchain_name: "lean".into(),
                toolchain_version: "4.9.0".into(),
                environment_digest: digest(&format!("env-{verifier}-{status:?}")),
            },
            status,
            evidence_digest: digest(&format!("evidence-{verifier}-{status:?}")),
            executor_signature: format!("signature-{verifier}"),
        }
    }

    fn fixture() -> (BTreeSet<String>, BTreeMap<String, Member>) {
        let admins = BTreeSet::from(["admin".to_string()]);
        let members = ["admin", "author", "verifier-a", "verifier-b"]
            .into_iter()
            .map(|peer| {
                (
                    peer.to_string(),
                    Member {
                        club: "organization".to_string(),
                        device: peer.to_string(),
                        additional_devices: BTreeSet::new(),
                        roles: BTreeSet::new(),
                    },
                )
            })
            .collect();
        (admins, members)
    }

    fn apply(
        state: &mut ResearchState,
        members: &BTreeMap<String, Member>,
        admins: &BTreeSet<String>,
        actor: &str,
        revision: &mut u64,
        action: Action,
    ) -> Result<()> {
        let mut next = state.clone();
        Research::transition(
            &mut next,
            &Context {
                actor,
                now_ms: 1000,
                revision: *revision,
                core: CoreView { admins, members },
                approved: false,
            },
            action,
        )?;
        *revision += 1;
        *state = next;
        Ok(())
    }

    #[test]
    fn registration_requires_member_and_rejects_duplicate_ids() -> Result<()> {
        let (admins, members) = fixture();
        let mut state = ResearchState::default();
        let mut revision = 0;
        let artifact = artifact("artifact-a", Vec::new());
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "stranger",
                &mut revision,
                Action::Register {
                    artifact: artifact.clone()
                }
            ),
            Err(Error::Denied)
        ));
        apply(
            &mut state,
            &members,
            &admins,
            "author",
            &mut revision,
            Action::Register {
                artifact: artifact.clone(),
            },
        )?;
        let record = &state.artifacts[&ArtifactId("artifact-a".into())];
        assert_eq!(record.artifact, artifact);
        assert_eq!(record.consensus, Consensus::Unverified);
        assert!(record.receipts.is_empty());
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "author",
                &mut revision,
                Action::Register { artifact }
            ),
            Err(Error::Conflict)
        ));
        Ok(())
    }

    #[test]
    fn registration_rejects_malformed_artifacts_and_unknown_dependencies() {
        let (admins, members) = fixture();
        let mut state = ResearchState::default();
        let mut revision = 0;
        let mut malformed = artifact("artifact-a", Vec::new());
        malformed.content_digest = "not-hex".into();
        assert!(
            apply(
                &mut state,
                &members,
                &admins,
                "author",
                &mut revision,
                Action::Register {
                    artifact: malformed
                }
            )
            .is_err()
        );
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "author",
                &mut revision,
                Action::Register {
                    artifact: artifact("artifact-b", vec![ArtifactId("missing".into())])
                }
            ),
            Err(Error::NotFound)
        ));
        assert!(state.artifacts.is_empty());
    }

    #[test]
    fn registration_appends_artifacts_in_topological_order() -> Result<()> {
        let (admins, members) = fixture();
        let mut state = ResearchState::default();
        let mut revision = 0;
        for (id, dependencies) in [
            ("artifact-a", Vec::new()),
            ("artifact-b", vec![ArtifactId("artifact-a".into())]),
            ("artifact-c", vec![ArtifactId("artifact-b".into())]),
        ] {
            apply(
                &mut state,
                &members,
                &admins,
                "author",
                &mut revision,
                Action::Register {
                    artifact: artifact(id, dependencies),
                },
            )?;
        }
        assert_eq!(state.artifacts.len(), 3);
        Ok(())
    }

    #[test]
    fn cycle_guard_rejects_edges_that_close_a_cycle() {
        let mut state = ResearchState::default();
        let id_a = ArtifactId("artifact-a".into());
        let id_b = ArtifactId("artifact-b".into());
        for (id, dependencies) in [
            (id_a.clone(), vec![id_b.clone()]),
            (id_b.clone(), vec![id_a.clone()]),
        ] {
            state.artifacts.insert(
                id.clone(),
                ArtifactRecord {
                    artifact: ResearchArtifact {
                        artifact_id: id,
                        content_digest: digest("content"),
                        kind: ArtifactKind::ProofModule,
                        dependencies,
                        author_commitment: digest("author"),
                    },
                    receipts: BTreeMap::new(),
                    consensus: Consensus::Unverified,
                    resolution: None,
                    attribution: None,
                },
            );
        }
        assert!(would_cycle(&state, &id_a, std::slice::from_ref(&id_b)));
        assert!(would_cycle(&state, &id_b, std::slice::from_ref(&id_a)));
        let id_c = ArtifactId("artifact-c".into());
        assert!(!would_cycle(&state, &id_c, std::slice::from_ref(&id_a)));
    }

    #[test]
    fn receipts_require_a_known_artifact_and_the_verifiers_own_member() -> Result<()> {
        let (admins, members) = fixture();
        let mut state = ResearchState::default();
        let mut revision = 0;
        let id = ArtifactId("artifact-a".into());
        let report = receipt(&id, "verifier-a", VerificationStatus::Verified);
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "verifier-a",
                &mut revision,
                Action::RecordReceipt {
                    receipt: report.clone()
                }
            ),
            Err(Error::NotFound)
        ));
        apply(
            &mut state,
            &members,
            &admins,
            "author",
            &mut revision,
            Action::Register {
                artifact: artifact("artifact-a", Vec::new()),
            },
        )?;
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "author",
                &mut revision,
                Action::RecordReceipt {
                    receipt: report.clone()
                }
            ),
            Err(Error::Denied)
        ));
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "stranger",
                &mut revision,
                Action::RecordReceipt { receipt: report }
            ),
            Err(Error::Denied)
        ));
        Ok(())
    }

    #[test]
    fn receipts_aggregate_across_verifiers_and_reject_duplicates() -> Result<()> {
        let (admins, members) = fixture();
        let mut state = ResearchState::default();
        let mut revision = 0;
        let id = ArtifactId("artifact-a".into());
        apply(
            &mut state,
            &members,
            &admins,
            "author",
            &mut revision,
            Action::Register {
                artifact: artifact("artifact-a", Vec::new()),
            },
        )?;
        let first = receipt(&id, "verifier-a", VerificationStatus::Verified);
        apply(
            &mut state,
            &members,
            &admins,
            "verifier-a",
            &mut revision,
            Action::RecordReceipt {
                receipt: first.clone(),
            },
        )?;
        assert_eq!(state.artifacts[&id].consensus, Consensus::Verified);
        let mut second = receipt(&id, "verifier-b", VerificationStatus::Verified);
        second.verifier_profile.toolchain_name = "sandboxed-python".into();
        apply(
            &mut state,
            &members,
            &admins,
            "verifier-b",
            &mut revision,
            Action::RecordReceipt {
                receipt: second.clone(),
            },
        )?;
        let record = &state.artifacts[&id];
        assert_eq!(record.receipts.len(), 2);
        assert_eq!(record.consensus, Consensus::Verified);
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "verifier-a",
                &mut revision,
                Action::RecordReceipt { receipt: first }
            ),
            Err(Error::Conflict)
        ));
        Ok(())
    }

    #[test]
    fn verified_failed_conflict_turns_consensus_uncertain() -> Result<()> {
        let (admins, members) = fixture();
        let mut state = ResearchState::default();
        let mut revision = 0;
        let id = ArtifactId("artifact-a".into());
        apply(
            &mut state,
            &members,
            &admins,
            "author",
            &mut revision,
            Action::Register {
                artifact: artifact("artifact-a", Vec::new()),
            },
        )?;
        apply(
            &mut state,
            &members,
            &admins,
            "verifier-a",
            &mut revision,
            Action::RecordReceipt {
                receipt: receipt(&id, "verifier-a", VerificationStatus::Verified),
            },
        )?;
        assert_eq!(state.artifacts[&id].consensus, Consensus::Verified);
        apply(
            &mut state,
            &members,
            &admins,
            "verifier-b",
            &mut revision,
            Action::RecordReceipt {
                receipt: receipt(&id, "verifier-b", VerificationStatus::Failed),
            },
        )?;
        assert_eq!(state.artifacts[&id].consensus, Consensus::Uncertain);
        Ok(())
    }

    #[test]
    fn unanimous_statuses_map_to_their_consensus() -> Result<()> {
        let (admins, members) = fixture();
        let mut state = ResearchState::default();
        let mut revision = 0;
        for (id, verifier, status, expected) in [
            (
                "artifact-failed",
                "verifier-a",
                VerificationStatus::Failed,
                Consensus::Failed,
            ),
            (
                "artifact-uncertain",
                "verifier-b",
                VerificationStatus::Uncertain,
                Consensus::Uncertain,
            ),
        ] {
            let artifact_id = ArtifactId(id.into());
            apply(
                &mut state,
                &members,
                &admins,
                "author",
                &mut revision,
                Action::Register {
                    artifact: artifact(id, Vec::new()),
                },
            )?;
            apply(
                &mut state,
                &members,
                &admins,
                verifier,
                &mut revision,
                Action::RecordReceipt {
                    receipt: receipt(&artifact_id, verifier, status),
                },
            )?;
            assert_eq!(state.artifacts[&artifact_id].consensus, expected);
        }
        Ok(())
    }

    fn uncertain_fixture(
        state: &mut ResearchState,
        members: &BTreeMap<String, Member>,
        admins: &BTreeSet<String>,
        revision: &mut u64,
    ) -> Result<ArtifactId> {
        let id = ArtifactId("artifact-a".into());
        apply(
            state,
            members,
            admins,
            "author",
            revision,
            Action::Register {
                artifact: artifact("artifact-a", Vec::new()),
            },
        )?;
        for (verifier, status) in [
            ("verifier-a", VerificationStatus::Verified),
            ("verifier-b", VerificationStatus::Failed),
        ] {
            apply(
                state,
                members,
                admins,
                verifier,
                revision,
                Action::RecordReceipt {
                    receipt: receipt(&id, verifier, status),
                },
            )?;
        }
        Ok(id)
    }

    #[test]
    fn resolve_requires_admin_and_uncertain_consensus() -> Result<()> {
        let (admins, members) = fixture();
        let mut state = ResearchState::default();
        let mut revision = 0;
        let id = uncertain_fixture(&mut state, &members, &admins, &mut revision)?;
        assert_eq!(state.artifacts[&id].consensus, Consensus::Uncertain);

        let resolve = || Action::Resolve {
            artifact: id.clone(),
            status: VerificationStatus::Verified,
            note: "reproduced the failure as a toolchain artifact".into(),
        };
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "author",
                &mut revision,
                resolve()
            ),
            Err(Error::Denied)
        ));
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "stranger",
                &mut revision,
                resolve()
            ),
            Err(Error::Denied)
        ));
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "admin",
                &mut revision,
                Action::Resolve {
                    artifact: id.clone(),
                    status: VerificationStatus::Uncertain,
                    note: "still unsure".into(),
                }
            ),
            Err(Error::Protocol(_))
        ));
        apply(
            &mut state,
            &members,
            &admins,
            "admin",
            &mut revision,
            resolve(),
        )?;
        let record = &state.artifacts[&id];
        assert_eq!(record.consensus, Consensus::Verified);
        let adjudication = record.resolution.as_ref().ok_or(Error::Denied)?;
        assert_eq!(adjudication.author, "admin");
        assert_eq!(adjudication.revision, revision - 1);
        Ok(())
    }

    #[test]
    fn resolution_seals_the_record_against_receipts_and_re_resolution() -> Result<()> {
        let (admins, members) = fixture();
        let mut state = ResearchState::default();
        let mut revision = 0;
        let id = uncertain_fixture(&mut state, &members, &admins, &mut revision)?;
        apply(
            &mut state,
            &members,
            &admins,
            "admin",
            &mut revision,
            Action::Resolve {
                artifact: id.clone(),
                status: VerificationStatus::Failed,
                note: "counterexample confirmed by the adjudication board".into(),
            },
        )?;
        assert_eq!(state.artifacts[&id].consensus, Consensus::Failed);
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "verifier-a",
                &mut revision,
                Action::RecordReceipt {
                    receipt: receipt(&id, "verifier-a", VerificationStatus::Verified)
                }
            ),
            Err(Error::Conflict)
        ));
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "admin",
                &mut revision,
                Action::Resolve {
                    artifact: id.clone(),
                    status: VerificationStatus::Verified,
                    note: "second thoughts".into(),
                }
            ),
            Err(Error::Conflict)
        ));
        Ok(())
    }

    #[test]
    fn authorship_stays_anonymous_until_claimed_with_the_nonce() -> Result<()> {
        let (admins, members) = fixture();
        let mut state = ResearchState::default();
        let mut revision = 0;
        let nonce = "0123456789abcdef";
        let id = ArtifactId("artifact-a".into());
        let mut artifact = artifact("artifact-a", Vec::new());
        artifact.author_commitment =
            attribution::commitment("author", nonce, "artifact-a", &artifact.content_digest);
        apply(
            &mut state,
            &members,
            &admins,
            "author",
            &mut revision,
            Action::Register {
                artifact: artifact.clone(),
            },
        )?;
        assert_eq!(state.artifacts[&id].attribution, None);

        let claim = |_actor: &str, secret: &str| Action::ClaimAuthorship {
            artifact: id.clone(),
            nonce: secret.into(),
        };
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "verifier-a",
                &mut revision,
                claim("verifier-a", nonce)
            ),
            Err(Error::Denied)
        ));
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "author",
                &mut revision,
                claim("author", "fedcba9876543210")
            ),
            Err(Error::Denied)
        ));
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "author",
                &mut revision,
                claim("author", "short")
            ),
            Err(Error::Denied)
        ));
        apply(
            &mut state,
            &members,
            &admins,
            "author",
            &mut revision,
            claim("author", nonce),
        )?;
        let attribution = state.artifacts[&id]
            .attribution
            .clone()
            .ok_or(Error::Denied)?;
        assert_eq!(attribution.author, "author");
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "author",
                &mut revision,
                claim("author", nonce)
            ),
            Err(Error::Conflict)
        ));
        Ok(())
    }

    #[test]
    fn resolve_rejects_unknown_artifacts_and_malformed_notes() -> Result<()> {
        let (admins, members) = fixture();
        let mut state = ResearchState::default();
        let mut revision = 0;
        let id = uncertain_fixture(&mut state, &members, &admins, &mut revision)?;
        assert!(matches!(
            apply(
                &mut state,
                &members,
                &admins,
                "admin",
                &mut revision,
                Action::Resolve {
                    artifact: ArtifactId("missing".into()),
                    status: VerificationStatus::Verified,
                    note: "no such artifact".into(),
                }
            ),
            Err(Error::NotFound)
        ));
        for note in [
            String::new(),
            "x".repeat(MAX_ADJUDICATION_NOTE_BYTES + 1),
            "bad\0note".into(),
        ] {
            assert!(matches!(
                apply(
                    &mut state,
                    &members,
                    &admins,
                    "admin",
                    &mut revision,
                    Action::Resolve {
                        artifact: id.clone(),
                        status: VerificationStatus::Verified,
                        note,
                    }
                ),
                Err(Error::Protocol(_))
            ));
        }
        Ok(())
    }
}
