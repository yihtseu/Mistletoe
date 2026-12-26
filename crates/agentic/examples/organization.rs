//! Add a club to an existing federation. Each invocation signs a single
//! record against the current verified history. An administrator publishes it.
use agentic::{Error, Result, bridge::Bridge, config};
use clap::{Args, Parser, ValueEnum};
use federation::{Identity, RecordBuilder};
use identity::trust::{TrustState, validate_chairs};
use protocol::{TrustAction, TrustRecord};
use serde_json::json;
use std::path::PathBuf;

#[derive(Clone, Copy, ValueEnum)]
enum Step {
    Propose,
    Approve,
    Execute,
}

#[derive(Args)]
struct Addition {
    /// Fresh succession identifier, shared by all signers.
    #[arg(long)]
    id: String,
    /// New organization within the local identity namespace.
    #[arg(long)]
    club: String,
    /// Existing member ID of the incoming representative.
    #[arg(long)]
    chair: String,
    /// Required distinct chairs after the change.
    #[arg(long)]
    quorum: usize,
}

#[derive(Parser)]
struct Command {
    step: Step,
    #[command(flatten)]
    addition: Addition,
    /// Local signing bridge with snapshot access.
    #[arg(long)]
    config: PathBuf,
    /// New file for the signed record. Publication is a separate operation.
    #[arg(long)]
    output: PathBuf,
}

impl Addition {
    fn sign(&self, step: Step, trust: &TrustState, key: &Identity) -> Result<TrustRecord> {
        let mut chairs = trust.chairs().clone();
        if chairs.contains_key(&self.club) || chairs.values().any(|member| member == &self.chair) {
            return Err(Error::protocol(
                "choose a new club and a distinct incoming chair",
            ));
        }
        if self.quorum < trust.quorum() {
            return Err(Error::protocol(
                "adding a club cannot reduce the current quorum",
            ));
        }
        chairs.insert(self.club.clone(), self.chair.clone());
        validate_chairs(&chairs, self.quorum)?;
        let id = self.id.clone();
        let action = match step {
            Step::Propose => TrustAction::ProposeSuccession {
                id,
                chairs,
                quorum: self.quorum,
            },
            Step::Approve | Step::Execute => {
                // Approval and execution records only carry the proposal ID.
                // Check the entire roster before signing either one.
                let proposal = trust.succession(&id).ok_or(Error::NotFound)?;
                if proposal.chairs != chairs || proposal.quorum != self.quorum {
                    return Err(Error::protocol(
                        "proposal differs from the requested addition",
                    ));
                }
                if matches!(step, Step::Approve) {
                    TrustAction::ApproveSuccession { id }
                } else {
                    TrustAction::ExecuteSuccession { id }
                }
            }
        };
        let mut draft = RecordBuilder::new(trust, action);
        draft.sign(key)?;
        draft.finish()
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Command::parse();
    let bridge = Bridge::new(config::read_json(&args.config)?)?;
    let (_, history) = bridge.snapshot().await?;
    let trust = bridge.config.manifest.verify_history(&history)?;
    let key = Identity::load(&bridge.config.key_file)?;
    let record = args.addition.sign(args.step, &trust, &key)?;
    config::create_json(&args.output, &record)?;
    println!(
        "{}",
        json!({
            "parent":trust.checkpoint(), "existing_chairs":trust.chairs(),
            "current_quorum":trust.quorum(), "club":args.addition.club,
            "chair":args.addition.chair, "quorum":args.addition.quorum,
            "action":record.action,
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use federation::{GenesisBuilder, Namespace};

    fn fixture() -> Result<(TrustState, Identity, Identity, Addition)> {
        let founder = Identity::generate();
        let incoming = Identity::generate();
        let (genesis, pin) = GenesisBuilder::new(Namespace::new("labs", 1)?, 1)
            .founder(founder.peer_id(), "founders", founder.public_key())
            .build()?;
        let mut trust = TrustState::new(&genesis, &pin)?;
        let chair = incoming.peer_id().to_string();
        let mut draft = RecordBuilder::confirm_member(
            &trust,
            &chair,
            "founders",
            Some(incoming.peer_id()),
            "manual",
        );
        draft.sign(&founder)?.sign(&incoming)?;
        trust.apply(&draft.finish()?)?;
        Ok((
            trust,
            founder,
            incoming,
            Addition {
                id: "add-lab".into(),
                club: "lab".into(),
                chair,
                quorum: 2,
            },
        ))
    }

    #[test]
    fn current_approval_and_incoming_consent_are_both_required() -> Result<()> {
        let (mut trust, founder, incoming, addition) = fixture()?;
        assert!(addition.sign(Step::Propose, &trust, &incoming).is_err());
        trust.apply(&addition.sign(Step::Propose, &trust, &founder)?)?;
        trust.apply(&addition.sign(Step::Approve, &trust, &founder)?)?;
        assert!(addition.sign(Step::Execute, &trust, &founder).is_err());
        trust.apply(&addition.sign(Step::Approve, &trust, &incoming)?)?;
        trust.apply(&addition.sign(Step::Execute, &trust, &founder)?)?;
        assert_eq!(trust.quorum(), 2);
        assert_eq!(trust.chairs()["founders"], founder.peer_id().to_string());
        assert_eq!(trust.chairs()["lab"], addition.chair);
        assert!(!trust.is_member(&addition.chair, "lab"));
        assert!(addition.sign(Step::Execute, &trust, &founder).is_err());
        Ok(())
    }

    #[test]
    fn refuses_to_lower_quorum_even_when_a_smaller_majority_is_valid() -> Result<()> {
        let keys: Vec<_> = (0..5).map(|_| Identity::generate()).collect();
        let mut root = GenesisBuilder::new(Namespace::new("labs", 1)?, 4);
        for (index, key) in keys[..4].iter().enumerate() {
            root = root.founder(key.peer_id(), format!("lab-{index}"), key.public_key());
        }
        let (genesis, pin) = root.build()?;
        let mut trust = TrustState::new(&genesis, &pin)?;
        let chair = keys[4].peer_id().to_string();
        let mut draft = RecordBuilder::confirm_member(
            &trust,
            &chair,
            "lab-0",
            Some(keys[4].peer_id()),
            "manual",
        );
        draft.sign(&keys[0])?.sign(&keys[4])?;
        trust.apply(&draft.finish()?)?;
        let mut addition = Addition {
            id: "fifth".into(),
            club: "lab-4".into(),
            chair,
            quorum: 3,
        };
        assert!(addition.sign(Step::Propose, &trust, &keys[0]).is_err());
        addition.quorum = 4;
        addition.sign(Step::Propose, &trust, &keys[0])?;
        Ok(())
    }

    #[test]
    fn refuses_mismatched_or_reused_chair_and_club() -> Result<()> {
        let (mut trust, founder, incoming, mut addition) = fixture()?;
        trust.apply(&addition.sign(Step::Propose, &trust, &founder)?)?;
        addition.club = "unexpected".into();
        assert!(addition.sign(Step::Approve, &trust, &incoming).is_err());
        addition.club = "founders".into();
        assert!(addition.sign(Step::Propose, &trust, &founder).is_err());
        addition.club = "new".into();
        addition.id = "fresh".into();
        addition.chair = founder.peer_id().to_string();
        assert!(addition.sign(Step::Propose, &trust, &founder).is_err());
        Ok(())
    }
}
