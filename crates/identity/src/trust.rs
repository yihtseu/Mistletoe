//! Replay-only identity facts. Signatures bind the federation, genesis and exact log parent.
use crate::{Error, Identity, PeerId, PublicKey, Result};
use protocol::{MAX_TRUST_RECORD, Namespace, digest};
pub use protocol::{
    TrustAction, TrustCheckpoint, TrustFounder, TrustGenesis, TrustRecord, TrustSignature,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
pub mod builder;
pub use builder::{GenesisBuilder, RecordBuilder};

const MAX_CHAIRS: usize = 128;
const MAX_DEVICES: usize = 8;
const MAX_EVIDENCE_TYPES: usize = 128;
const MAX_FACTS: usize = 100_000;

use protocol::validate_identifier as identifier;
fn json<T: serde::Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| Error::Protocol(e.to_string()))
}
fn key(bytes: &[u8]) -> Result<PublicKey> {
    PublicKey::from_bytes(bytes).map_err(|_| Error::Denied)
}
/// Validate chair-count and distinct-member majority rules for governance and terminal previews.
pub fn validate_chairs(chairs: &BTreeMap<String, String>, quorum: usize) -> Result<()> {
    let voters: BTreeSet<_> = chairs.values().collect();
    if chairs.is_empty()
        || chairs.len() > MAX_CHAIRS
        || quorum <= voters.len() / 2
        || quorum > voters.len()
    {
        return Err(Error::Denied);
    }
    Ok(())
}
#[derive(Clone, Debug, serde::Serialize)]
pub struct Verifier {
    pub club: String,
    pub device: String,
    pub evidence: BTreeSet<String>,
    pub revoked: bool,
}
#[derive(Clone, Debug, serde::Serialize)]
pub struct Service {
    pub audience: String,
    pub club: String,
}
#[derive(Clone, Debug, serde::Serialize)]
pub struct Permission {
    pub member: String,
    pub service: String,
    pub permission: String,
    pub revoked: bool,
}
#[derive(Clone, Debug, serde::Serialize)]
pub struct Succession {
    pub chairs: BTreeMap<String, String>,
    pub quorum: usize,
    pub epoch: u64,
    pub approvals: BTreeSet<String>,
    pub accepted: BTreeSet<String>,
    pub closed: bool,
}
/// Construct only from a pinned genesis followed by verified records, never a remote snapshot.
#[derive(Clone, Debug, serde::Serialize)]
pub struct TrustState {
    namespace: Namespace,
    checkpoint: TrustCheckpoint,
    // Genesis provisions its own bounded roster. Reserve the entire fact
    // budget for subsequent enrollments, even if several chairs share a member.
    #[serde(skip)]
    founding_members: usize,
    #[serde(skip)]
    founding_memberships: usize,
    members: BTreeMap<String, BTreeSet<String>>,
    devices: BTreeMap<String, String>,
    revoked_devices: BTreeSet<String>,
    memberships: BTreeSet<(String, String)>,
    revoked_memberships: BTreeSet<(String, String)>,
    attributes: BTreeMap<String, BTreeMap<String, String>>,
    chair_epoch: u64,
    successions: BTreeMap<String, Succession>,
    chairs: BTreeMap<String, String>,
    quorum: usize,
    verifiers: BTreeMap<String, Verifier>,
    services: BTreeMap<String, Service>,
    permissions: BTreeMap<String, Permission>,
    // The same right may have several independent grants. Keep their IDs
    // in the final key position so revoking one preserves the others.
    #[serde(skip)]
    active_grants: BTreeSet<(String, String, String, String)>,
}
type Change<'a> = Box<dyn FnOnce(&mut TrustState) + 'a>;

impl TrustState {
    pub fn new(genesis: &TrustGenesis, pinned: &str) -> Result<Self> {
        Self::new_with_namespace(genesis, pinned, genesis.namespace.clone())
    }
    pub fn new_with_namespace(
        genesis: &TrustGenesis,
        pinned: &str,
        namespace: Namespace,
    ) -> Result<Self> {
        namespace.validate()?;
        genesis.namespace.validate()?;
        if !namespace.same_signing_domain(&genesis.namespace) {
            return Err(Error::protocol(
                "namespace signing domain does not match identity genesis",
            ));
        }
        if genesis.founders.is_empty() || genesis.founders.len() > MAX_CHAIRS {
            return Err(Error::Capacity);
        }
        let hash = digest(&json(genesis)?);
        if hash != pinned {
            return Err(Error::Denied);
        }
        let mut state = Self {
            namespace,
            checkpoint: TrustCheckpoint {
                genesis: hash.clone(),
                sequence: 0,
                head: hash,
            },
            founding_members: 0,
            founding_memberships: 0,
            members: BTreeMap::new(),
            devices: BTreeMap::new(),
            revoked_devices: BTreeSet::new(),
            memberships: BTreeSet::new(),
            revoked_memberships: BTreeSet::new(),
            chairs: BTreeMap::new(),
            attributes: BTreeMap::new(),
            chair_epoch: 0,
            successions: BTreeMap::new(),
            quorum: genesis.quorum,
            verifiers: BTreeMap::new(),
            services: BTreeMap::new(),
            permissions: BTreeMap::new(),
            active_grants: BTreeSet::new(),
        };
        for founder in &genesis.founders {
            identifier(&founder.member)?;
            identifier(&founder.club)?;
            let device = key(&founder.public_key)?.to_peer_id().to_string();
            if state
                .chairs
                .insert(founder.club.clone(), founder.member.clone())
                .is_some()
            {
                return Err(Error::Denied);
            }
            state.check_binding(&founder.member, &device)?;
            state.bind(&founder.member, &device);
            state
                .memberships
                .insert((founder.member.clone(), founder.club.clone()));
        }
        validate_chairs(&state.chairs, state.quorum)?;
        state.founding_members = state.members.len();
        state.founding_memberships = state.memberships.len();
        Ok(state)
    }
    pub fn namespace(&self) -> &Namespace {
        &self.namespace
    }
    pub fn genesis_digest(genesis: &TrustGenesis) -> Result<String> {
        genesis.namespace.validate()?;
        Ok(digest(&json(genesis)?))
    }
    pub fn checkpoint(&self) -> &TrustCheckpoint {
        &self.checkpoint
    }
    pub fn member_for_device(&self, device: &str) -> Option<&str> {
        if self.revoked_devices.contains(device) {
            return None;
        }
        self.devices.get(device).map(String::as_str)
    }
    pub fn is_member(&self, member: &str, club: &str) -> bool {
        self.memberships.contains(&(member.into(), club.into()))
    }
    fn member_clubs<'a>(&'a self, member: &'a str) -> impl Iterator<Item = &'a String> {
        self.memberships
            .range((member.to_owned(), String::new())..)
            .take_while(move |(m, _)| m == member)
            .map(|(_, club)| club)
    }
    pub fn clubs(&self, member: &str) -> BTreeSet<String> {
        self.member_clubs(member).cloned().collect()
    }
    /// Consumer-defined attributes currently bound to a member.
    pub fn attributes(&self, member: &str) -> BTreeMap<String, String> {
        self.attributes.get(member).cloned().unwrap_or_default()
    }
    pub fn attribute(&self, member: &str, kind: &str) -> Option<&str> {
        self.attributes.get(member)?.get(kind).map(String::as_str)
    }
    pub fn members(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.members
    }
    pub fn chairs(&self) -> &BTreeMap<String, String> {
        &self.chairs
    }
    pub fn quorum(&self) -> usize {
        self.quorum
    }
    pub fn succession(&self, id: &str) -> Option<&Succession> {
        self.successions.get(id)
    }
    pub fn permits(&self, device: &str, audience: &str, service: &str, permission: &str) -> bool {
        let Some(member) = self.member_for_device(device) else {
            return false;
        };
        self.services
            .get(service)
            .is_some_and(|s| s.audience == audience)
            && self
                .active_grants
                .range(
                    (
                        member.into(),
                        service.into(),
                        permission.into(),
                        String::new(),
                    )..,
                )
                .next()
                .is_some_and(|(m, s, p, _)| m == member && s == service && p == permission)
    }
    pub fn draft(&self, action: TrustAction) -> TrustRecord {
        TrustRecord {
            federation: self.namespace.organization.clone(),
            genesis: self.checkpoint.genesis.clone(),
            sequence: self.checkpoint.sequence + 1,
            previous: self.checkpoint.head.clone(),
            action,
            signatures: Vec::new(),
        }
    }
    pub fn apply(&mut self, record: &TrustRecord) -> Result<()> {
        self.apply_with(record, |_, _| Ok(()))
    }

    /// Validate before the durability barrier. A failed write leaves the state untouched.
    pub fn apply_with(
        &mut self,
        record: &TrustRecord,
        persist: impl FnOnce(&[u8], &TrustCheckpoint) -> Result<()>,
    ) -> Result<()> {
        let change = self.prepare_record(record, persist)?;
        change(self);
        Ok(())
    }

    /// Finish verification and persistence before acquiring the publication
    /// lock. The returned operation can only update this exact borrowed head.
    pub fn stage_shared<'a>(
        state: &'a mut Arc<Self>,
        record: &'a TrustRecord,
        persist: impl FnOnce(&[u8], &TrustCheckpoint) -> Result<()>,
    ) -> Result<impl FnOnce() -> Arc<Self> + 'a> {
        let change = state.prepare_record(record, persist)?;
        Ok(move || {
            change(Arc::make_mut(state));
            state.clone()
        })
    }

    fn prepare_record<'a>(
        &self,
        record: &'a TrustRecord,
        persist: impl FnOnce(&[u8], &TrustCheckpoint) -> Result<()>,
    ) -> Result<Change<'a>> {
        let encoded = json(record)?;
        if encoded.len() > MAX_TRUST_RECORD
            || record.federation != self.namespace.organization
            || record.genesis != self.checkpoint.genesis
            || record.previous != self.checkpoint.head
            || Some(record.sequence) != self.checkpoint.sequence.checked_add(1)
        {
            return Err(Error::Denied);
        }
        let signers = verify_signatures(record, &self.namespace)?;
        let change = self.prepare(&record.action, &signers)?;
        let checkpoint = TrustCheckpoint {
            genesis: self.checkpoint.genesis.clone(),
            sequence: record.sequence,
            head: digest(&encoded),
        };
        persist(&encoded, &checkpoint)?;
        Ok(Box::new(move |state| {
            change(state);
            state.checkpoint = checkpoint;
        }))
    }
    fn check_binding(&self, member: &str, device: &str) -> Result<()> {
        identifier(member)?;
        device.parse::<PeerId>().map_err(|_| Error::Denied)?;
        if self.revoked_devices.contains(device)
            || self.devices.get(device).is_some_and(|m| m != member)
        {
            return Err(Error::Denied);
        }
        if let Some(devices) = self.members.get(member) {
            if devices.len() >= MAX_DEVICES && !devices.contains(device) {
                return Err(Error::Capacity);
            }
        } else if self.members.len() >= MAX_FACTS + self.founding_members {
            return Err(Error::Capacity);
        }
        Ok(())
    }
    fn bind(&mut self, member: &str, device: &str) {
        self.members
            .entry(member.into())
            .or_default()
            .insert(device.into());
        self.devices.insert(device.into(), member.into());
    }
    fn signed_member(&self, member: &str, signers: &BTreeSet<String>) -> bool {
        signers
            .iter()
            .any(|d| self.member_for_device(d) == Some(member))
    }
    fn chair(&self, club: &str, signers: &BTreeSet<String>) -> bool {
        self.chairs
            .get(club)
            .is_some_and(|m| self.signed_member(m, signers))
    }
    fn majority(&self, signers: &BTreeSet<String>) -> bool {
        self.chairs
            .values()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|m| self.signed_member(m, signers))
            .count()
            >= self.quorum
    }
    fn recovery(&self, _member: &str, signers: &BTreeSet<String>) -> bool {
        // A club chair must not seize a global identity and inherit permissions granted by other clubs.
        self.majority(signers)
    }
    // Enrollment touches only a few entries. Prepare those changes without copying the
    // full federation. Less frequent governance actions still stage an isolated copy.
    fn prepare<'a>(
        &self,
        action: &'a TrustAction,
        signers: &BTreeSet<String>,
    ) -> Result<Change<'a>> {
        // Revoked keys cannot participate even as an extra signature.
        if signers.iter().any(|d| self.revoked_devices.contains(d)) {
            return Err(Error::Denied);
        }
        match action {
            TrustAction::ConfirmMember {
                member,
                club,
                device,
                evidence,
                verifier,
            } => {
                identifier(member)?;
                identifier(club)?;
                identifier(evidence)?;
                let manual = self.chair(club, signers);
                let automated = verifier
                    .as_ref()
                    .and_then(|id| self.verifiers.get(id))
                    .is_some_and(|v| {
                        !v.revoked
                            && v.club == *club
                            && v.evidence.contains(evidence)
                            && signers.contains(&v.device)
                            && !self.revoked_devices.contains(&v.device)
                    });
                let membership = (member.clone(), club.clone());
                if !manual && (!automated || self.revoked_memberships.contains(&membership)) {
                    return Err(Error::Denied);
                }
                if let Some(device) = device {
                    if !signers.contains(device) {
                        return Err(Error::Denied);
                    }
                    // An attestor cannot append its own key to somebody else's existing identity.
                    if self.members.contains_key(member) && !self.signed_member(member, signers) {
                        return Err(Error::Denied);
                    }
                    self.check_binding(member, device)?;
                } else if !self.members.contains_key(member) {
                    return Err(Error::Denied);
                }
                if self.memberships.len() >= MAX_FACTS + self.founding_memberships
                    && !self.memberships.contains(&membership)
                {
                    return Err(Error::Capacity);
                }
                Ok(Box::new(move |state| {
                    if let Some(device) = device {
                        state.bind(member, device);
                    }
                    state.revoked_memberships.remove(&membership);
                    state.memberships.insert(membership);
                }))
            }
            TrustAction::GrantPermission {
                id,
                member,
                service,
                permission,
            } => {
                identifier(id)?;
                identifier(permission)?;
                let s = self.services.get(service).ok_or(Error::NotFound)?;
                if !self.chair(&s.club, signers)
                    || !self.members.contains_key(member)
                    || self.permissions.contains_key(id)
                {
                    return Err(Error::Denied);
                }
                if self.permissions.len() >= MAX_FACTS {
                    return Err(Error::Capacity);
                }
                Ok(Box::new(move |state| {
                    state.active_grants.insert((
                        member.clone(),
                        service.clone(),
                        permission.clone(),
                        id.clone(),
                    ));
                    state.permissions.insert(
                        id.clone(),
                        Permission {
                            member: member.clone(),
                            service: service.clone(),
                            permission: permission.clone(),
                            revoked: false,
                        },
                    );
                }))
            }
            TrustAction::RevokePermission { id } => {
                let p = self.permissions.get(id).ok_or(Error::NotFound)?;
                let service = self.services.get(&p.service).ok_or(Error::NotFound)?;
                if !self.chair(&service.club, signers) {
                    return Err(Error::Denied);
                }
                Ok(Box::new(move |state| state.revoke_permission(id)))
            }
            TrustAction::RevokeMembership { member, club } => {
                if !self.chair(club, signers) {
                    return Err(Error::Denied);
                }
                let membership = (member.clone(), club.clone());
                if !self.memberships.contains(&membership) {
                    return if self.revoked_memberships.contains(&membership) {
                        Ok(Box::new(|_| {}))
                    } else {
                        Err(Error::Denied)
                    };
                }
                let last = self.member_clubs(member).nth(1).is_none();
                let grants: Vec<_> = self
                    .active_grants
                    .range((member.clone(), String::new(), String::new(), String::new())..)
                    .take_while(|(m, _, _, _)| m == member)
                    .filter(|(_, service, _, _)| {
                        last || self.services.get(service).is_some_and(|s| s.club == *club)
                    })
                    .map(|(_, _, _, id)| id.clone())
                    .collect();
                Ok(Box::new(move |state| {
                    state.memberships.remove(&membership);
                    state.revoked_memberships.insert(membership);
                    if last && let Some(devices) = state.members.get_mut(member) {
                        state.revoked_devices.extend(std::mem::take(devices));
                    }
                    for id in grants {
                        state.revoke_permission(&id);
                    }
                }))
            }
            _ => {
                let mut next = self.clone();
                next.transition(action, signers)?;
                Ok(Box::new(move |state| *state = next))
            }
        }
    }
    fn revoke_permission(&mut self, id: &str) {
        if let Some(grant) = self.permissions.get_mut(id) {
            grant.revoked = true;
            self.active_grants.remove(&(
                grant.member.clone(),
                grant.service.clone(),
                grant.permission.clone(),
                id.to_owned(),
            ));
        }
    }
    fn transition(&mut self, action: &TrustAction, signers: &BTreeSet<String>) -> Result<()> {
        match action {
            TrustAction::ConfirmMember { .. }
            | TrustAction::GrantPermission { .. }
            | TrustAction::RevokeMembership { .. }
            | TrustAction::RevokePermission { .. } => {
                return Err(Error::Denied);
            }
            TrustAction::BindAttribute {
                member,
                club,
                kind,
                value,
            } => {
                identifier(member)?;
                identifier(club)?;
                identifier(kind)?;
                identifier(value)?;
                if !(self.chair(club, signers)
                    || self.verifiers.values().any(|v| {
                        !v.revoked
                            && v.club == *club
                            && v.evidence.contains(kind)
                            && signers.contains(&v.device)
                            && !self.revoked_devices.contains(&v.device)
                    }))
                    || !self.signed_member(member, signers)
                    || !self.is_member(member, club)
                    || self
                        .attributes
                        .iter()
                        .any(|(m, attributes)| m != member && attributes.get(kind) == Some(value))
                {
                    return Err(Error::Denied);
                }
                self.attributes
                    .entry(member.clone())
                    .or_default()
                    .insert(kind.clone(), value.clone());
            }
            TrustAction::UnbindAttribute { member, kind } => {
                identifier(member)?;
                identifier(kind)?;
                if self.attribute(member, kind).is_none()
                    || !(self.signed_member(member, signers) || self.recovery(member, signers))
                {
                    return Err(Error::Denied);
                }
                let attributes = self.attributes.get_mut(member).ok_or(Error::Denied)?;
                attributes.remove(kind);
                if attributes.is_empty() {
                    self.attributes.remove(member);
                }
            }
            TrustAction::BindDevice { member, device } => {
                if !self.members.contains_key(member)
                    || !signers.contains(device)
                    || !(self.signed_member(member, signers) || self.recovery(member, signers))
                {
                    return Err(Error::Denied);
                }
                self.check_binding(member, device)?;
                self.bind(member, device);
            }
            TrustAction::RevokeDevice { member, device } => {
                if self.member_for_device(device) != Some(member)
                    || !(self.signed_member(member, signers) || self.recovery(member, signers))
                {
                    return Err(Error::Denied);
                }
                // A chair remains in office even with no usable device; quorum recovery is separate.
                self.members
                    .get_mut(member)
                    .ok_or(Error::Denied)?
                    .remove(device);
                self.revoked_devices.insert(device.clone());
            }
            TrustAction::ProposeSuccession { id, chairs, quorum } => {
                identifier(id)?;
                validate_chairs(chairs, *quorum)?;
                if !self.chairs.values().any(|m| self.signed_member(m, signers))
                    || self.successions.contains_key(id)
                    || self.successions.len() >= MAX_FACTS
                {
                    return Err(Error::Denied);
                }
                for (club, member) in chairs {
                    identifier(club)?;
                    if self.members.get(member).is_none_or(BTreeSet::is_empty) {
                        return Err(Error::Denied);
                    }
                }
                self.successions.insert(
                    id.clone(),
                    Succession {
                        chairs: chairs.clone(),
                        quorum: *quorum,
                        epoch: self.chair_epoch,
                        approvals: BTreeSet::new(),
                        accepted: BTreeSet::new(),
                        closed: false,
                    },
                );
            }
            TrustAction::ApproveSuccession { id } => {
                let proposal = self.successions.get(id).ok_or(Error::NotFound)?;
                if proposal.closed || proposal.epoch != self.chair_epoch {
                    return Err(Error::Denied);
                }
                let approvals: BTreeSet<_> = self
                    .chairs
                    .values()
                    .filter(|m| self.signed_member(m, signers))
                    .cloned()
                    .collect();
                let accepted: BTreeSet<_> = proposal
                    .chairs
                    .values()
                    .filter(|m| self.signed_member(m, signers))
                    .cloned()
                    .collect();
                if approvals.is_empty() && accepted.is_empty() {
                    return Err(Error::Denied);
                }
                let proposal = self.successions.get_mut(id).ok_or(Error::NotFound)?;
                proposal.approvals.extend(approvals);
                proposal.accepted.extend(accepted);
            }
            TrustAction::ExecuteSuccession { id } => {
                let proposal = self.successions.get(id).ok_or(Error::NotFound)?;
                if proposal.closed
                    || proposal.epoch != self.chair_epoch
                    || proposal.approvals.len() < self.quorum
                    || !self.chairs.values().any(|m| self.signed_member(m, signers))
                {
                    return Err(Error::Denied);
                }
                for (club, member) in &proposal.chairs {
                    if self.members.get(member).is_none_or(BTreeSet::is_empty)
                        || (self.chairs.get(club) != Some(member)
                            && !proposal.accepted.contains(member))
                    {
                        return Err(Error::Denied);
                    }
                }
                self.chairs = proposal.chairs.clone();
                self.quorum = proposal.quorum;
                self.chair_epoch = self.chair_epoch.checked_add(1).ok_or(Error::Capacity)?;
                self.successions.get_mut(id).ok_or(Error::NotFound)?.closed = true;
            }
            TrustAction::CancelSuccession { id } => {
                if !self.majority(signers) {
                    return Err(Error::Denied);
                }
                let proposal = self.successions.get_mut(id).ok_or(Error::NotFound)?;
                if proposal.epoch != self.chair_epoch || proposal.closed {
                    return Err(Error::Denied);
                }
                proposal.closed = true;
            }
            TrustAction::AuthorizeVerifier {
                id,
                club,
                device,
                evidence,
            } => {
                identifier(id)?;
                device.parse::<PeerId>().map_err(|_| Error::Denied)?;
                if !self.chair(club, signers)
                    || evidence.is_empty()
                    || evidence.len() > MAX_EVIDENCE_TYPES
                    || self.verifiers.contains_key(id)
                    || self.verifiers.len() >= MAX_FACTS
                    || self.revoked_devices.contains(device)
                {
                    return Err(Error::Denied);
                }
                for e in evidence {
                    identifier(e)?;
                }
                self.verifiers.insert(
                    id.clone(),
                    Verifier {
                        club: club.clone(),
                        device: device.clone(),
                        evidence: evidence.clone(),
                        revoked: false,
                    },
                );
            }
            TrustAction::RevokeVerifier { id } => {
                let v = self.verifiers.get(id).ok_or(Error::NotFound)?;
                if !self.chair(&v.club, signers) {
                    return Err(Error::Denied);
                }
                self.verifiers.get_mut(id).ok_or(Error::NotFound)?.revoked = true;
            }
            TrustAction::RegisterService {
                service,
                audience,
                club,
            } => {
                identifier(service)?;
                audience.parse::<PeerId>().map_err(|_| Error::Denied)?;
                if !self.chair(club, signers)
                    || !signers.contains(audience)
                    || self.services.contains_key(service)
                    || self.services.len() >= MAX_FACTS
                {
                    return Err(Error::Denied);
                }
                self.services.insert(
                    service.clone(),
                    Service {
                        audience: audience.clone(),
                        club: club.clone(),
                    },
                );
            }
        }
        Ok(())
    }
}
fn signing_bytes(record: &TrustRecord, namespace: &Namespace) -> Result<Vec<u8>> {
    namespace.validate()?;
    let mut unsigned = record.clone();
    unsigned.signatures.clear();
    Ok([
        namespace.trust_signing_domain().as_slice(),
        &json(&unsigned)?,
    ]
    .concat())
}
pub fn sign_with_namespace(
    record: &mut TrustRecord,
    identity: &Identity,
    namespace: &Namespace,
) -> Result<()> {
    let public_key = identity.public_key().to_bytes();
    if record.signatures.iter().any(|s| s.public_key == public_key) {
        return Err(Error::Denied);
    }
    let signature = identity.sign(&signing_bytes(record, namespace)?)?;
    record.signatures.push(TrustSignature {
        public_key,
        signature,
    });
    record
        .signatures
        .sort_by(|a, b| a.public_key.cmp(&b.public_key));
    Ok(())
}
pub fn verify_signatures_with_namespace(
    record: &TrustRecord,
    namespace: &Namespace,
) -> Result<BTreeSet<String>> {
    if json(record)?.len() > MAX_TRUST_RECORD {
        return Err(Error::Denied);
    }
    verify_signatures(record, namespace)
}
fn verify_signatures(record: &TrustRecord, namespace: &Namespace) -> Result<BTreeSet<String>> {
    if record.signatures.is_empty() || record.signatures.len() > MAX_CHAIRS + MAX_DEVICES {
        return Err(Error::Denied);
    }
    let bytes = signing_bytes(record, namespace)?;
    let mut signers = BTreeSet::new();
    let mut previous = None;
    for signature in &record.signatures {
        if previous.is_some_and(|p| p >= &signature.public_key) {
            return Err(Error::Denied);
        }
        previous = Some(&signature.public_key);
        let key = key(&signature.public_key)?;
        if !key.verify(&bytes, &signature.signature)
            || !signers.insert(key.to_peer_id().to_string())
        {
            return Err(Error::Denied);
        }
    }
    Ok(signers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_index_tracks_independent_grants_and_memberships() -> Result<()> {
        let a = Identity::generate();
        let b = Identity::generate();
        let member = Identity::generate();
        let device = member.peer_id().to_string();
        let (genesis, pin) = GenesisBuilder::new(Namespace::new("lookup", 1)?, 2)
            .founder(a.peer_id(), "alpha", a.public_key())
            .founder(b.peer_id(), "beta", b.public_key())
            .build()?;
        let mut state = TrustState::new(&genesis, &pin)?;
        let apply = |state: &mut TrustState, action, keys: &[&Identity]| -> Result<()> {
            let mut record = RecordBuilder::new(state, action);
            for key in keys {
                record.sign(key)?;
            }
            state.apply(&record.build())
        };
        let confirm = |club: &str| TrustAction::ConfirmMember {
            member: "member".into(),
            club: club.into(),
            device: Some(device.clone()),
            evidence: "manual".into(),
            verifier: None,
        };
        for (chair, club) in [(&a, "alpha"), (&b, "beta")] {
            apply(&mut state, confirm(club), &[chair, &member])?;
            apply(
                &mut state,
                TrustAction::RegisterService {
                    audience: chair.peer_id().to_string(),
                    service: club.into(),
                    club: club.into(),
                },
                &[chair],
            )?;
            for suffix in ["one", "two"] {
                apply(
                    &mut state,
                    TrustAction::GrantPermission {
                        id: format!("{club}-{suffix}"),
                        member: "member".into(),
                        service: club.into(),
                        permission: "read".into(),
                    },
                    &[chair],
                )?;
            }
        }
        let allowed = |state: &TrustState, chair: &Identity, club: &str| {
            state.permits(&device, &chair.peer_id().to_string(), club, "read")
        };
        assert_eq!(
            state.clubs("member"),
            BTreeSet::from(["alpha".into(), "beta".into()])
        );
        assert!(state.clubs("mem").is_empty());
        assert!(!allowed(&state, &a, "beta"));
        for _ in 0..2 {
            apply(
                &mut state,
                TrustAction::RevokePermission {
                    id: "alpha-one".into(),
                },
                &[&a],
            )?;
            assert!(allowed(&state, &a, "alpha"));
        }
        for (chair, club) in [(&a, "alpha"), (&b, "beta")] {
            apply(
                &mut state,
                TrustAction::RevokeMembership {
                    member: "member".into(),
                    club: club.into(),
                },
                &[chair],
            )?;
            assert!(!allowed(&state, chair, club));
            if club == "alpha" {
                assert!(allowed(&state, &b, "beta"));
                assert_eq!(state.clubs("member"), BTreeSet::from(["beta".into()]));
                apply(&mut state, confirm("alpha"), &[&a, &member])?;
                assert!(!allowed(&state, &a, "alpha"));
                apply(
                    &mut state,
                    TrustAction::RevokeMembership {
                        member: "member".into(),
                        club: "alpha".into(),
                    },
                    &[&a],
                )?;
            }
        }
        assert!(state.clubs("member").is_empty());
        assert!(state.member_for_device(&device).is_none());
        assert!(state.active_grants.is_empty());
        assert!(state.permissions.values().all(|p| p.revoked));
        Ok(())
    }

    #[test]
    fn founder_roster_does_not_consume_enrollment_slots() -> Result<()> {
        let founder = Identity::generate();
        let (genesis, pin) = GenesisBuilder::new(Namespace::new("capacity", 1)?, 1)
            .founder(founder.peer_id(), "lab", founder.public_key())
            .build()?;
        let mut state = TrustState::new(&genesis, &pin)?;

        // Populate only the two indices checked by confirmation. Exercise the
        // last slot and the first rejection with actual signed records.
        for i in 1..100_000 {
            let id = format!("member-{i}");
            state.members.insert(id.clone(), BTreeSet::new());
            state.memberships.insert((id, "lab".into()));
        }
        let confirmation = |state: &TrustState, member: &Identity| -> Result<TrustRecord> {
            let mut record = RecordBuilder::confirm_member(
                state,
                member.peer_id().to_string(),
                "lab",
                Some(member.peer_id()),
                "manual",
            );
            record.sign(&founder)?.sign(member)?;
            Ok(record.build())
        };
        let last = Identity::generate();
        state.apply(&confirmation(&state, &last)?)?;
        assert_eq!(state.members().len(), 100_001);
        assert_eq!(state.memberships.len(), 100_001);
        let before = state.checkpoint().clone();
        let overflow = confirmation(&state, &Identity::generate())?;
        let mut wrote = false;
        let outcome = state.apply_with(&overflow, |_, _| {
            wrote = true;
            Ok(())
        });
        assert!(matches!(outcome, Err(Error::Capacity)));
        assert!(!wrote);
        assert_eq!(state.checkpoint(), &before);
        assert_eq!(state.members().len(), 100_001);
        Ok(())
    }
}
