//! Live member admission. The chair and the applicant never share a signing key.
use agentic::{
    Error, Result, SERVICE,
    bridge::Bridge,
    config::{self, BridgeConfig, Manifest},
};
use federation::{Identity, RecordBuilder};
use identity::trust::{sign_with_namespace, verify_signatures_with_namespace};
use protocol::{TrustAction, TrustRecord};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::BTreeMap, path::Path};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Invitation {
    manifest: Manifest,
    endpoint: String,
    node_peer: String,
    pinned_voters: Option<BTreeMap<u64, state::governance::ConsensusPeer>>,
}

impl Invitation {
    // Bind the endpoint, voter set and exact identity head as well as the genesis.
    fn pin(&self) -> Result<String> {
        Ok(protocol::digest(
            &serde_json::to_vec(self).map_err(Error::protocol)?,
        ))
    }
}

pub async fn invite(config: BridgeConfig, output: &Path) -> Result<()> {
    if config::endpoint(&config.endpoint)?.query().is_some() {
        return Err(Error::protocol(
            "use a public endpoint without query parameters",
        ));
    }
    let bridge = Bridge::new(config)?;
    let (_, history) = bridge.snapshot().await?;
    let mut manifest = bridge.config.manifest;
    manifest.records = history.records;
    let invitation = Invitation {
        manifest,
        endpoint: bridge.config.endpoint,
        node_peer: bridge.config.node_peer,
        pinned_voters: bridge.config.pinned_voters,
    };
    config::create_json(output, &invitation)?;
    println!("{}", json!({"pin": invitation.pin()?}));
    Ok(())
}

fn confirmation(peer: &str, group: &str) -> TrustAction {
    TrustAction::ConfirmMember {
        member: peer.into(),
        club: group.into(),
        device: Some(peer.into()),
        evidence: "manual".into(),
        verifier: None,
    }
}

pub fn join(
    invite: &Path,
    pin: &str,
    key: &Path,
    member: Option<&str>,
    config: &Path,
    output: &Path,
) -> Result<()> {
    let invitation: Invitation = config::read_json(invite)?;
    if invitation.pin()? != pin {
        return Err(Error::protocol("invitation pin mismatch"));
    }
    let local = BridgeConfig {
        manifest: invitation.manifest,
        key_file: key.canonicalize()?,
        endpoint: invitation.endpoint,
        node_peer: invitation.node_peer,
        pinned_voters: invitation.pinned_voters,
    };
    let key = Identity::load(&local.key_file)?;
    let peer = key.peer_id().to_string();
    let trust = local.manifest.trust()?;
    if trust.members().contains_key(&peer) || trust.member_for_device(&peer).is_some() {
        return Err(Error::protocol("join requires a new member and device"));
    }
    let mut draft = match member {
        Some(member) if trust.is_member(member, &local.manifest.group) => {
            RecordBuilder::bind_device(&trust, member, key.peer_id())
        }
        Some(_) => {
            return Err(Error::protocol(
                "member does not belong to the invited group",
            ));
        }
        None => RecordBuilder::new(&trust, confirmation(&peer, &local.manifest.group)),
    };
    draft.sign(&key)?;
    config::create_json(config, &local)?;
    config::create_json(output, draft.record())?;
    println!("{}", json!({"peer":peer,"status":"pending"}));
    Ok(())
}

pub async fn approve(
    config: BridgeConfig,
    peer: &str,
    mut request: TrustRecord,
    permission: &str,
) -> Result<()> {
    let manifest = &config.manifest;
    let namespace = &manifest.genesis.namespace;
    if request.action != confirmation(peer, &manifest.group)
        || request.genesis != manifest.genesis_pin
        || request.signatures.len() != 1
        || !verify_signatures_with_namespace(&request, namespace)?.contains(peer)
    {
        return Err(Error::Denied);
    }
    let chair = Identity::load(&config.key_file)?;
    sign_with_namespace(&mut request, &chair, namespace)?;
    let bridge = Bridge::new(config)?;
    let (_, history) = bridge.snapshot().await?;
    let mut trust = bridge.config.manifest.verify_history(&history)?;
    let id = format!("{peer}-{permission}");
    let grant = TrustAction::GrantPermission {
        id: id.clone(),
        member: peer.into(),
        service: SERVICE.into(),
        permission: permission.into(),
    };
    let head = trust.checkpoint().sequence;
    let fresh = request.sequence == head + 1;
    if fresh {
        if trust.members().contains_key(peer) || trust.member_for_device(peer).is_some() {
            return Err(Error::Denied);
        }
        trust.apply(&request)?;
    } else {
        // A lost response may leave either append committed. Only resume at
        // this exact confirmation, never across a later revocation.
        let mut recent = history.records.iter().rev();
        let granted = head.checked_sub(request.sequence) == Some(1)
            && recent.next().is_some_and(|record| record.action == grant);
        if (!granted && head != request.sequence) || recent.next() != Some(&request) {
            return Err(Error::protocol(
                "identity history changed; request a fresh invitation",
            ));
        }
        if granted {
            println!(
                "{}",
                json!({"peer":peer,"grant":id,"status":"already approved"})
            );
            return Ok(());
        }
    }
    // Check both records locally before publishing the first.
    let mut draft = RecordBuilder::new(&trust, grant);
    draft.sign(&chair)?;
    let grant = draft.finish()?;
    if fresh {
        bridge.call("identity_append", json!(request)).await?;
    }
    bridge
        .call("identity_append", json!(grant))
        .await
        .map_err(|e| {
            Error::protocol(format!(
                "membership confirmed; retry approval or review the missing grant: {e}"
            ))
        })?;
    println!("{}", json!({"peer":peer,"grant":id,"status":"approved"}));
    Ok(())
}
