//! Offline construction using explicit roots, replayed state, and device signatures.
use super::*;

/// Builds a validated identity root and its canonical pin without touching storage.
pub struct GenesisBuilder {
    genesis: TrustGenesis,
}
impl GenesisBuilder {
    pub fn new(namespace: Namespace, quorum: usize) -> Self {
        Self {
            genesis: TrustGenesis {
                namespace,
                founders: Vec::new(),
                quorum,
            },
        }
    }
    /// `peer` is the founder's initial member identity. Its public key is the first device.
    pub fn founder(mut self, peer: PeerId, club: impl Into<String>, public_key: PublicKey) -> Self {
        self.genesis.founders.push(TrustFounder {
            member: peer.to_string(),
            club: club.into(),
            public_key: public_key.to_bytes(),
        });
        self
    }
    pub fn build(self) -> Result<(TrustGenesis, String)> {
        if self.genesis.founders.is_empty() {
            return Err(Error::protocol("genesis requires at least one founder"));
        }
        let chairs = self
            .genesis
            .founders
            .iter()
            .map(|f| (f.club.clone(), f.member.clone()))
            .collect();
        validate_chairs(&chairs, self.genesis.quorum).map_err(|_| Error::protocol(
            "genesis quorum must be a strict majority of distinct founders and cannot exceed their count",
        ))?;
        let pin = TrustState::genesis_digest(&self.genesis)?;
        TrustState::new(&self.genesis, &pin)
            .map_err(|e| Error::protocol(format!("invalid founder: {e}")))?;
        Ok((self.genesis, pin))
    }
}

/// Drafts against a supplied, locally replayed log state.
/// `build` returns unsigned bytes; `finish` checks all signatures and action authorization.
pub struct RecordBuilder<'a> {
    state: &'a TrustState,
    record: TrustRecord,
    quorum: bool,
}
impl<'a> RecordBuilder<'a> {
    pub fn new(state: &'a TrustState, action: TrustAction) -> Self {
        Self {
            state,
            record: state.draft(action),
            quorum: false,
        }
    }
    pub fn bind_device(state: &'a TrustState, member: impl Into<String>, device: PeerId) -> Self {
        Self::new(
            state,
            TrustAction::BindDevice {
                member: member.into(),
                device: device.to_string(),
            },
        )
    }
    pub fn revoke_device(state: &'a TrustState, member: impl Into<String>, device: PeerId) -> Self {
        Self::new(
            state,
            TrustAction::RevokeDevice {
                member: member.into(),
                device: device.to_string(),
            },
        )
    }
    pub fn grant_permission(
        state: &'a TrustState,
        id: impl Into<String>,
        member: impl Into<String>,
        service: impl Into<String>,
        permission: impl Into<String>,
    ) -> Self {
        Self::new(
            state,
            TrustAction::GrantPermission {
                id: id.into(),
                member: member.into(),
                service: service.into(),
                permission: permission.into(),
            },
        )
    }
    pub fn revoke_membership(
        state: &'a TrustState,
        member: impl Into<String>,
        club: impl Into<String>,
    ) -> Self {
        Self::new(
            state,
            TrustAction::RevokeMembership {
                member: member.into(),
                club: club.into(),
            },
        )
    }
    /// Manual confirmation; use `new` for a configured verifier's evidence.
    pub fn confirm_member(
        state: &'a TrustState,
        member: impl Into<String>,
        club: impl Into<String>,
        device: Option<PeerId>,
        evidence: impl Into<String>,
    ) -> Self {
        Self::new(
            state,
            TrustAction::ConfirmMember {
                member: member.into(),
                club: club.into(),
                device: device.map(|p| p.to_string()),
                evidence: evidence.into(),
                verifier: None,
            },
        )
    }
    pub fn build(self) -> TrustRecord {
        self.record
    }
    pub fn record(&self) -> &TrustRecord {
        &self.record
    }
    pub fn sign(&mut self, identity: &Identity) -> Result<&mut Self> {
        sign_with_namespace(&mut self.record, identity, self.state.namespace())?;
        Ok(self)
    }
    /// Collect a signature made over this exact unsigned record on another device.
    /// Invalid or duplicate signatures leave the draft unchanged.
    pub fn collect_signature(&mut self, signature: TrustSignature) -> Result<&mut Self> {
        let mut candidate = self.record.clone();
        candidate.signatures.push(signature);
        candidate
            .signatures
            .sort_by(|a, b| a.public_key.cmp(&b.public_key));
        verify_signatures_with_namespace(&candidate, self.state.namespace())
            .map_err(|_| Error::protocol("invalid or duplicate device signature for this draft"))?;
        self.record = candidate;
        Ok(self)
    }
    /// Require the current chair quorum in addition to the action's usual rules.
    /// Recovery actions enforce their quorum through replay even without this option.
    pub fn require_quorum(mut self) -> Self {
        self.quorum = true;
        self
    }
    pub fn finish(self) -> Result<TrustRecord> {
        let signers = verify_signatures_with_namespace(&self.record, self.state.namespace())
            .map_err(|_| Error::protocol("identity record requires valid device signatures"))?;
        if self.quorum && !self.state.majority(&signers) {
            return Err(Error::protocol(
                "identity record has insufficient distinct chair signatures for quorum",
            ));
        }
        // Drafts are created by this builder against the borrowed state.
        if let Err(error) = self.state.prepare(&self.record.action, &signers) {
            return Err(match error {
                Error::Capacity => Error::Capacity,
                _ => Error::protocol(format!(
                    "identity record cannot be applied; check required device signatures, chair quorum, and action inputs: {error}",
                )),
            });
        }
        Ok(self.record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Identity, Identity, TrustState) {
        let a = Identity::generate();
        let b = Identity::generate();
        let (genesis, pin) = GenesisBuilder::new(Namespace::new("outside", 1).unwrap(), 2)
            .founder(a.peer_id(), "alpha", a.public_key())
            .founder(b.peer_id(), "beta", b.public_key())
            .build()
            .unwrap();
        (a, b, TrustState::new(&genesis, &pin).unwrap())
    }
    #[test]
    fn genesis_builder_validates_founders_quorum_and_pin() {
        let namespace = Namespace::new("outside", 1).unwrap();
        assert!(
            GenesisBuilder::new(namespace.clone(), 1)
                .build()
                .unwrap_err()
                .to_string()
                .contains("founder")
        );
        let key = Identity::generate();
        for quorum in [0, 2] {
            assert!(
                GenesisBuilder::new(namespace.clone(), quorum)
                    .founder(key.peer_id(), "alpha", key.public_key())
                    .build()
                    .unwrap_err()
                    .to_string()
                    .contains("quorum")
            );
        }
        let (a, b, state) = setup();
        let (genesis, pin) = GenesisBuilder::new(namespace, 2)
            .founder(a.peer_id(), "alpha", a.public_key())
            .founder(b.peer_id(), "beta", b.public_key())
            .build()
            .unwrap();
        assert_eq!(pin, TrustState::genesis_digest(&genesis).unwrap());
        assert_eq!(state.checkpoint().genesis, pin);
    }
    #[test]
    fn record_builders_replay_all_five_actions_with_exact_log_parents() {
        let (a, _b, mut state) = setup();
        let a_member = a.peer_id().to_string();
        let device = Identity::generate();
        let mut bind = RecordBuilder::bind_device(&state, &a_member, device.peer_id());
        let unsigned = bind.record().clone();
        assert_eq!(unsigned.sequence, 1);
        assert_eq!(unsigned.previous, state.checkpoint().head);
        assert!(unsigned.signatures.is_empty());
        bind.sign(&a).unwrap().sign(&device).unwrap();
        state.apply(&bind.finish().unwrap()).unwrap();
        let mut revoke = RecordBuilder::revoke_device(&state, &a_member, device.peer_id());
        revoke.sign(&a).unwrap();
        state.apply(&revoke.finish().unwrap()).unwrap();
        let member = Identity::generate();
        let mut confirm = RecordBuilder::confirm_member(
            &state,
            member.peer_id().to_string(),
            "alpha",
            Some(member.peer_id()),
            "manual",
        );
        confirm.sign(&a).unwrap().sign(&member).unwrap();
        state.apply(&confirm.finish().unwrap()).unwrap();
        let mut service = RecordBuilder::new(
            &state,
            TrustAction::RegisterService {
                service: "office".into(),
                audience: a_member.clone(),
                club: "alpha".into(),
            },
        );
        service.sign(&a).unwrap();
        state.apply(&service.finish().unwrap()).unwrap();
        let mut grant = RecordBuilder::grant_permission(
            &state,
            "admin",
            member.peer_id().to_string(),
            "office",
            "admin",
        );
        grant.sign(&a).unwrap();
        state.apply(&grant.finish().unwrap()).unwrap();
        assert!(state.permits(&member.peer_id().to_string(), &a_member, "office", "admin"));
        let mut revoke =
            RecordBuilder::revoke_membership(&state, member.peer_id().to_string(), "alpha");
        revoke.sign(&a).unwrap();
        let record = revoke.finish().unwrap();
        assert_eq!(record.sequence, state.checkpoint().sequence + 1);
        assert_eq!(record.previous, state.checkpoint().head);
        state.apply(&record).unwrap();
        assert_eq!(state.member_for_device(&member.peer_id().to_string()), None);
    }
    #[test]
    fn offline_signature_collection_rejects_missing_duplicate_and_wrong_draft_signatures() {
        let (a, b, state) = setup();
        let new = Identity::generate();
        let unsigned =
            RecordBuilder::bind_device(&state, a.peer_id().to_string(), new.peer_id()).build();
        let mut builder = RecordBuilder::new(&state, unsigned.action.clone()).require_quorum();
        assert!(
            RecordBuilder::new(&state, unsigned.action.clone())
                .finish()
                .is_err()
        );
        builder.sign(&a).unwrap();
        let mut remote = unsigned.clone();
        sign_with_namespace(&mut remote, &b, state.namespace()).unwrap();
        let signature = remote.signatures[0].clone();
        builder.collect_signature(signature.clone()).unwrap();
        assert!(builder.collect_signature(signature).is_err());
        let mut wrong = unsigned.clone();
        wrong.previous = "wrong".into();
        sign_with_namespace(&mut wrong, &new, state.namespace()).unwrap();
        assert!(
            builder
                .collect_signature(wrong.signatures[0].clone())
                .is_err()
        );
        // Chair quorum cannot substitute for the new device's proof of possession.
        assert!(builder.finish().is_err());
        let mut builder = RecordBuilder::new(&state, unsigned.action.clone()).require_quorum();
        builder.sign(&a).unwrap().sign(&new).unwrap();
        assert!(builder.finish().unwrap_err().to_string().contains("quorum"));
        let mut builder = RecordBuilder::new(&state, unsigned.action).require_quorum();
        builder
            .sign(&a)
            .unwrap()
            .sign(&new)
            .unwrap()
            .sign(&b)
            .unwrap();
        state.clone().apply(&builder.finish().unwrap()).unwrap();
        // Recovery of another member requires distinct chair voters even without require_quorum.
        let outsider = Identity::generate();
        let mut confirmation = RecordBuilder::confirm_member(
            &state,
            "lost",
            "alpha",
            Some(outsider.peer_id()),
            "manual",
        );
        confirmation.sign(&a).unwrap().sign(&outsider).unwrap();
        let mut recovered = state.clone();
        recovered.apply(&confirmation.finish().unwrap()).unwrap();
        let replacement = Identity::generate();
        let mut recovery = RecordBuilder::bind_device(&recovered, "lost", replacement.peer_id());
        recovery.sign(&a).unwrap().sign(&replacement).unwrap();
        assert!(recovery.finish().is_err());
        let mut recovery = RecordBuilder::bind_device(&recovered, "lost", replacement.peer_id());
        recovery
            .sign(&a)
            .unwrap()
            .sign(&b)
            .unwrap()
            .sign(&replacement)
            .unwrap();
        recovered.apply(&recovery.finish().unwrap()).unwrap();
    }
}
