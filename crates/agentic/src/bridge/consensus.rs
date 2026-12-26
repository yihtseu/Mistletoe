//! Review and submit membership changes against a verified application head.
//! Raft telemetry is advisory. It never supplies the roster used for signing.
use super::Bridge;
use crate::{Error, Result, SERVICE};
use serde::Deserialize;
use serde_json::{Value, json};
use state::governance::{Action, ConsensusPeer, validate_consensus_members};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    revision: u64,
    members: Vec<Member>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Member {
    /// Canonical decimal Raft ID. Keep existing IDs and never reuse a retired one.
    id: String,
    peer: String,
    addresses: Vec<String>,
}

impl Change {
    fn roster(self) -> Result<BTreeMap<u64, ConsensusPeer>> {
        let mut voters = BTreeMap::new();
        for Member {
            id,
            peer,
            addresses,
        } in self.members
        {
            let number: u64 = id.parse().map_err(Error::protocol)?;
            if number.to_string() != id
                || voters.contains_key(&number)
                || addresses.iter().collect::<BTreeSet<_>>().len() != addresses.len()
            {
                return Err(Error::Denied);
            }
            voters.insert(number, ConsensusPeer { peer, addresses });
        }
        validate_consensus_members(&voters)?;
        Ok(voters)
    }
}

impl Bridge {
    pub(super) async fn consensus_status(&self) -> Result<Value> {
        let (response, _) = self.current().await?;
        let state = response.state.ok_or(Error::Denied)?;
        let metrics = self.remote_call("consensus_voters", json!({})).await?;
        let voters: BTreeMap<u64, ConsensusPeer> =
            serde_json::from_value(metrics["voters"].clone()).map_err(Error::protocol)?;
        let members: Vec<_> = state.consensus_members.iter()
            .map(|(id, node)| json!({"id": id.to_string(), "peer": node.peer, "addresses": node.addresses}))
            .collect();
        let retired_ids: Vec<_> = state
            .retired_consensus_ids
            .iter()
            .map(u64::to_string)
            .collect();
        Ok(json!({
            "revision":state.revision,
            "members":members,
            "retired_ids":retired_ids,
            "voters":voters,
            "leader":metrics["leader"],
            "learners":metrics["learners"],
            "local_id":metrics["local_id"],
            "running":metrics["running"],
            "last_log_index":metrics["last_log_index"],
            "applied_index":metrics["applied_index"],
            "snapshot_index":metrics["snapshot_index"],
            "purged_index":metrics["purged_index"],
            "converged":metrics["stable"] == true && metrics["learners"] == json!([]) && voters == state.consensus_members
        }))
    }

    pub(super) async fn set_consensus_members(&self, change: Change) -> Result<Value> {
        let revision = change.revision;
        let members = change.roster()?;
        let (response, checkpoint) = self.current().await?;
        let state = response.state.as_ref().ok_or(Error::Denied)?;
        if revision != state.revision {
            return Err(Error::Conflict);
        }
        {
            let trust = self.trust.lock().await;
            if trust.checkpoint() != &checkpoint
                || !trust.permits(
                    &self.signer().to_string(),
                    &self.config.manifest.audience,
                    SERVICE,
                    "admin",
                )
            {
                return Err(Error::Denied);
            }
            // Admission policy for the agentic signing bridge. Keep historic
            // administrator-signed commands replayable in domain-neutral governance.
            for (id, peer) in &members {
                if !state.consensus_members.contains_key(id)
                    && trust.member_for_device(&peer.peer).is_none()
                {
                    return Err(Error::protocol(
                        "enroll each new voter device before admission",
                    ));
                }
            }
        }
        self.submit(
            response,
            checkpoint,
            Action::SetConsensusMembers { members },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voter_inputs_preserve_full_width_ids_and_reject_ambiguous_rosters() -> Result<()> {
        let peer = identity::Identity::generate().peer_id().to_string();
        let address = format!("/ip4/127.0.0.1/tcp/4100/p2p/{peer}");
        let member = json!({"id":u64::MAX.to_string(),"peer":peer,"addresses":[address]});
        let parse = |members: Value| {
            serde_json::from_value::<Change>(json!({"revision":0,"members":members}))
                .map_err(Error::protocol)?
                .roster()
        };
        assert!(parse(json!([member]))?.contains_key(&u64::MAX));
        assert!(parse(json!([member, member, member])).is_err());
        for invalid in [
            json!(1),
            json!("01"),
            json!("0"),
            json!("18446744073709551616"),
        ] {
            let mut altered = member.clone();
            altered["id"] = invalid;
            assert!(parse(json!([altered])).is_err());
        }
        let mut altered = member.clone();
        altered["addresses"] = json!([address, address]);
        assert!(parse(json!([altered])).is_err());
        altered["addresses"] = json!([address]);
        altered["peer"] = json!(identity::Identity::generate().peer_id().to_string());
        assert!(parse(json!([altered])).is_err());
        Ok(())
    }
}
