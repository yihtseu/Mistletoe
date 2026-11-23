//! Node domain assembly. The executable composes the deterministic capability
//! domain and the research artifact domain into the single domain hosted by
//! the federation state machine; transitions stay in the state crates.
use serde::{Deserialize, Serialize};
use state::{
    Context, Domain, Result,
    agentic::{Agentic, AgenticState},
    research::{Action as ResearchAction, Research, ResearchState},
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Domains;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainsState {
    #[serde(flatten)]
    pub agentic: AgenticState,
    #[serde(flatten)]
    pub research: ResearchState,
}

/// Both variants serialize exactly like their inner domain action, so the wire
/// format of existing agentic actions is unchanged. Deserialization tries the
/// agentic action types before the research ones; the `type` tags are disjoint.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum DomainsAction {
    Agentic(protocol::agentic::Action),
    Research(ResearchAction),
}

impl From<protocol::agentic::Action> for DomainsAction {
    fn from(action: protocol::agentic::Action) -> Self {
        Self::Agentic(action)
    }
}
impl From<ResearchAction> for DomainsAction {
    fn from(action: ResearchAction) -> Self {
        Self::Research(action)
    }
}

impl Domain for Domains {
    type State = DomainsState;
    type Action = DomainsAction;

    fn transition(
        state: &mut DomainsState,
        ctx: &Context<'_>,
        action: DomainsAction,
    ) -> Result<()> {
        match action {
            DomainsAction::Agentic(action) => Agentic::transition(&mut state.agentic, ctx, action),
            DomainsAction::Research(action) => {
                Research::transition(&mut state.research, ctx, action)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use state::Error;
    use std::collections::BTreeSet;

    fn binding() -> protocol::TrustBusinessBinding {
        protocol::TrustBusinessBinding {
            genesis: protocol::digest(b"genesis"),
            namespace: "governance".into(),
            audience: identity::Identity::generate().peer_id().to_string(),
            service: crate::SERVICE.into(),
            club: "club".into(),
        }
    }

    #[test]
    fn state_serializes_agentic_and_research_fields_without_collision() -> Result<()> {
        let mut state = state::State::<Domains>::new(binding())?;
        state.domain.agentic.tools.insert(
            protocol::agentic::ToolId("tool".into()),
            protocol::agentic::RegisteredTool {
                definition: protocol::agentic::Tool {
                    id: protocol::agentic::ToolId("tool".into()),
                    service: "local".into(),
                    name: "tool".into(),
                    description: "tool".into(),
                    input_schema: serde_json::json!({"type": "object"}),
                    executors: BTreeSet::new(),
                    allowed_owners: BTreeSet::new(),
                    units: 1,
                    requires_approval: false,
                    enabled: true,
                },
                generation: 1,
            },
        );
        state.domain.research.artifacts.insert(
            protocol::research::ArtifactId("artifact".into()),
            state::research::ArtifactRecord {
                artifact: protocol::research::ResearchArtifact {
                    artifact_id: protocol::research::ArtifactId("artifact".into()),
                    content_digest: protocol::digest(b"content"),
                    kind: protocol::research::ArtifactKind::ProofModule,
                    dependencies: Vec::new(),
                    author_commitment: protocol::digest(b"author"),
                },
                receipts: Default::default(),
                consensus: state::research::Consensus::Unverified,
                resolution: None,
                attribution: None,
            },
        );
        let encoded = serde_json::to_value(&state).map_err(Error::protocol)?;
        assert!(encoded["tools"].is_object());
        assert!(encoded["artifacts"].is_object());
        let decoded: state::State<Domains> =
            serde_json::from_value(encoded).map_err(Error::protocol)?;
        assert_eq!(decoded.domain, state.domain);
        Ok(())
    }

    #[test]
    fn actions_roundtrip_through_their_domain_tags() -> Result<()> {
        let agentic = serde_json::json!({"type": "tick"});
        let parsed: DomainsAction =
            serde_json::from_value(agentic.clone()).map_err(Error::protocol)?;
        assert_eq!(
            serde_json::to_value(&parsed).map_err(Error::protocol)?,
            agentic
        );

        let research = serde_json::json!({
            "type": "register",
            "artifact": {
                "artifact_id": "artifact-a",
                "content_digest": protocol::digest(b"content"),
                "kind": "dataset",
                "dependencies": [],
                "author_commitment": protocol::digest(b"author"),
            },
        });
        let parsed: DomainsAction =
            serde_json::from_value(research.clone()).map_err(Error::protocol)?;
        assert_eq!(
            serde_json::to_value(&parsed).map_err(Error::protocol)?,
            research
        );
        Ok(())
    }

    #[test]
    fn unknown_domain_action_is_rejected() {
        assert!(
            serde_json::from_value::<DomainsAction>(serde_json::json!({
                "type": "unknown_action"
            }))
            .is_err()
        );
    }
}
