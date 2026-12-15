//! Deterministic research artifact registry, dependency-DAG validation, and
//! multi-verifier receipt consensus.
use crate::{Context, Domain, Error, Result};
use protocol::TrustBusinessBinding;
pub use protocol::research::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Research domain marker; the core owns identity, revision and approvals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Research;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResearchState {
    pub artifacts: BTreeMap<ArtifactId, ArtifactRecord>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub research_verifiers: BTreeSet<VerifierId>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactRecord {
    pub artifact: ResearchArtifact,
    pub registrant: String,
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

/// Aggregated verification consensus for an artifact.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Consensus {
    Unverified,
    Verified,
    Failed,
    Uncertain,
}

pub const RECEIPT_QUORUM: usize = 2;

fn consensus(receipts: &BTreeMap<VerifierId, VerificationReceipt>) -> Consensus {
    let statuses: BTreeSet<_> = receipts.values().map(|receipt| receipt.status).collect();
    if statuses.len() > 1 || statuses.contains(&VerificationStatus::Uncertain) {
        return Consensus::Uncertain;
    }
    if receipts.len() < RECEIPT_QUORUM {
        return Consensus::Unverified;
    }
    if statuses.contains(&VerificationStatus::Verified) {
        Consensus::Verified
    } else {
        Consensus::Failed
    }
}

fn verify_receipt(
    receipt: &VerificationReceipt,
    binding: &TrustBusinessBinding,
    artifact: &ResearchArtifact,
    device: &str,
) -> Result<()> {
    identity::verify_device_signature(
        device,
        &receipt.executor_public_key,
        &receipt.signing_bytes(binding, &artifact.content_digest)?,
        &receipt.executor_signature,
    )
}

impl Domain for Research {
    type State = ResearchState;
    type Action = Action;

    fn transition(state: &mut ResearchState, ctx: &Context<'_>, action: Action) -> Result<()> {
        match action {
            Action::Register { artifact } => {
                let (member, _) = ctx.member()?;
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
                state.artifacts.insert(
                    id,
                    ArtifactRecord {
                        artifact,
                        registrant: member.into(),
                        receipts: BTreeMap::new(),
                        consensus: Consensus::Unverified,
                        resolution: None,
                        attribution: None,
                    },
                );
            }
            Action::SetResearchVerifier { verifier, enabled } => {
                ctx.member()?;
                if !ctx.core.admins.contains(ctx.actor) {
                    return Err(Error::Denied);
                }
                verifier.validate()?;
                if enabled {
                    if !ctx.core.members.contains_key(&verifier.0) {
                        return Err(Error::NotFound);
                    }
                    state.research_verifiers.insert(verifier);
                } else {
                    state.research_verifiers.remove(&verifier);
                }
            }
            Action::RecordReceipt { receipt } => {
                let (member, _) = ctx.member()?;
                receipt.validate()?;
                let verifier = &receipt.verifier_profile.verifier_id;
                if member != verifier.0 || !state.research_verifiers.contains(verifier) {
                    return Err(Error::Denied);
                }
                let record = state
                    .artifacts
                    .get_mut(&receipt.artifact_id)
                    .ok_or(Error::NotFound)?;
                if record.registrant == member
                    || record
                        .attribution
                        .as_ref()
                        .is_some_and(|author| author.author == member)
                {
                    return Err(Error::Denied);
                }
                if record.resolution.is_some() || record.receipts.contains_key(verifier) {
                    return Err(Error::Conflict);
                }
                verify_receipt(&receipt, ctx.core.binding, &record.artifact, ctx.actor)?;
                record.receipts.insert(verifier.clone(), receipt);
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
                let (member, _) = ctx.member()?;
                artifact.validate()?;
                attribution::validate_nonce(&nonce)?;
                let record = state.artifacts.get_mut(&artifact).ok_or(Error::NotFound)?;
                if record.attribution.is_some()
                    || record.receipts.contains_key(&VerifierId(member.into()))
                {
                    return Err(Error::Conflict);
                }
                if !attribution::opens(
                    &record.artifact.author_commitment,
                    member,
                    &nonce,
                    &record.artifact.artifact_id.0,
                    &record.artifact.content_digest,
                ) {
                    return Err(Error::Denied);
                }
                record.attribution = Some(Attribution {
                    author: member.into(),
                    revision: ctx.revision,
                });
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

    fn verifier_key(member: &str) -> &'static identity::Identity {
        static KEYS: std::sync::OnceLock<BTreeMap<&str, identity::Identity>> =
            std::sync::OnceLock::new();
        &KEYS.get_or_init(|| {
            ["verifier-a", "verifier-b", "verifier-c"]
                .into_iter()
                .map(|id| (id, identity::Identity::generate()))
                .collect()
        })[member]
    }

    fn binding() -> TrustBusinessBinding {
        TrustBusinessBinding {
            genesis: digest("genesis"),
            namespace: "governance".into(),
            audience: "operator".into(),
            service: "research".into(),
            club: "organization".into(),
        }
    }

    fn receipt(
        artifact_id: &ArtifactId,
        verifier: &str,
        status: VerificationStatus,
    ) -> VerificationReceipt {
        let mut receipt = VerificationReceipt {
            artifact_id: artifact_id.clone(),
            verifier_profile: VerifierProfile {
                verifier_id: VerifierId(verifier.into()),
                toolchain_name: "lean".into(),
                toolchain_version: "4.9.0".into(),
                environment_digest: digest(&format!("env-{verifier}-{status:?}")),
            },
            status,
            evidence_digest: digest(&format!("evidence-{verifier}-{status:?}")),
            executor_public_key: verifier_key(verifier).public_key().to_bytes(),
            executor_signature: Vec::new(),
        };
        receipt.executor_signature = verifier_key(verifier)
            .sign(
                &receipt
                    .signing_bytes(&binding(), &digest(&format!("content-{}", artifact_id.0)))
                    .expect("receipt bytes"),
            )
            .expect("receipt signature");
        receipt
    }

    fn research_state() -> ResearchState {
        ResearchState {
            research_verifiers: ["verifier-a", "verifier-b"]
                .into_iter()
                .map(|id| VerifierId(id.into()))
                .collect(),
            ..ResearchState::default()
        }
    }

    fn fixture() -> (BTreeSet<String>, BTreeMap<String, Member>) {
        let admins = BTreeSet::from(["admin".to_string()]);
        let members = ["admin", "author", "verifier-a", "verifier-b", "verifier-c"]
            .into_iter()
            .map(|peer| {
                (
                    peer.to_string(),
                    Member {
                        club: "organization".to_string(),
                        device: if peer.starts_with("verifier-") {
                            verifier_key(peer).peer_id().to_string()
                        } else {
                            peer.to_string()
                        },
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
                actor: members
                    .get(actor)
                    .map_or(actor, |member| member.device.as_str()),
                now_ms: 1000,
                revision: *revision,
                core: CoreView {
                    binding: &binding(),
                    admins,
                    members,
                },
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
        let mut state = research_state();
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
        let mut state = research_state();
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
        let mut state = research_state();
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
    fn receipts_require_a_known_artifact_and_the_verifiers_own_member() -> Result<()> {
        let (admins, members) = fixture();
        let mut state = research_state();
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
        for (verifier, receipt) in [
            (
                "verifier-c",
                receipt(&id, "verifier-c", VerificationStatus::Failed),
            ),
            (
                "verifier-a",
                VerificationReceipt {
                    status: VerificationStatus::Failed,
                    ..receipt(&id, "verifier-a", VerificationStatus::Verified)
                },
            ),
        ] {
            assert!(matches!(
                apply(
                    &mut state,
                    &members,
                    &admins,
                    verifier,
                    &mut revision,
                    Action::RecordReceipt { receipt }
                ),
                Err(Error::Denied)
            ));
        }
        assert!(state.artifacts[&id].receipts.is_empty());
        Ok(())
    }

    #[test]
    fn receipts_aggregate_across_verifiers_and_reject_duplicates() -> Result<()> {
        let (admins, members) = fixture();
        let mut state = research_state();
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
        assert_eq!(state.artifacts[&id].consensus, Consensus::Unverified);
        let second = receipt(&id, "verifier-b", VerificationStatus::Verified);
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
        let mut state = research_state();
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
        assert_eq!(state.artifacts[&id].consensus, Consensus::Unverified);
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
        let mut state = research_state();
        let mut revision = 0;
        for (id, verifier, status, expected) in [
            (
                "artifact-failed",
                "verifier-a",
                VerificationStatus::Failed,
                Consensus::Unverified,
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
        let mut state = research_state();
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
        let mut state = research_state();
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
    fn authorship_opens_with_the_members_nonce() -> Result<()> {
        let (admins, members) = fixture();
        let mut state = research_state();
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
        let mut state = research_state();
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
