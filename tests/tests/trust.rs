use identity::{
    Identity,
    trust::{self, TrustState},
};
use journal::trust::TrustLog;
use protocol::*;
use std::{collections::BTreeMap, time::Duration};
struct Fixture {
    roots: Vec<Identity>,
    genesis: TrustGenesis,
    state: TrustState,
}

fn membership_revocation_fixture() -> (Fixture, [Identity; 2], Identity) {
    let mut f = Fixture::new();
    let devices = [Identity::generate(), Identity::generate()];
    let host = Identity::generate();
    f.member("person", &devices[0]);
    let record = f.record(
        TrustAction::BindDevice {
            member: "person".into(),
            device: devices[1].peer_id().to_string(),
        },
        &[&devices[0], &devices[1]],
    );
    f.state.apply(&record).unwrap();
    for (service, club) in [("ops", "club-0"), ("office", "club-1")] {
        let record = f.record(
            TrustAction::RegisterService {
                service: service.into(),
                audience: host.peer_id().to_string(),
                club: club.into(),
            },
            &[&f.roots[0], &f.roots[1], &host],
        );
        f.state.apply(&record).unwrap();
    }
    for (id, member, service) in [
        ("ops-access", "person", "ops"),
        ("office-access", "person", "office"),
        ("old-access", "person", "ops"),
        ("unrelated-ops-access", "founder-0", "ops"),
        ("unrelated-access", "founder-1", "office"),
    ] {
        let record = f.record(
            TrustAction::GrantPermission {
                id: id.into(),
                member: member.into(),
                service: service.into(),
                permission: "manage".into(),
            },
            &[&f.roots[0], &f.roots[1]],
        );
        f.state.apply(&record).unwrap();
    }
    let record = f.record(
        TrustAction::RevokePermission {
            id: "old-access".into(),
        },
        &[&f.roots[0]],
    );
    f.state.apply(&record).unwrap();
    (f, devices, host)
}

#[test]
fn last_membership_revocation_cascades_to_all_devices_and_permissions() {
    let (mut f, devices, host) = membership_revocation_fixture();
    let before = serde_json::to_value(&f.state).unwrap();
    for device in &devices {
        for service in ["ops", "office"] {
            assert!(f.state.permits(
                &device.peer_id().to_string(),
                &host.peer_id().to_string(),
                service,
                "manage"
            ));
        }
    }
    let record = f.record(
        TrustAction::RevokeMembership {
            member: "person".into(),
            club: "club-0".into(),
        },
        &[&f.roots[0]],
    );
    f.state.apply(&record).unwrap();
    assert!(f.state.clubs("person").is_empty());
    assert!(f.state.members()["person"].is_empty());
    let after = serde_json::to_value(&f.state).unwrap();
    assert_eq!(
        before.as_object().unwrap().keys().collect::<Vec<_>>(),
        after.as_object().unwrap().keys().collect::<Vec<_>>()
    );
    for device in &devices {
        let device = device.peer_id().to_string();
        assert_eq!(f.state.member_for_device(&device), None);
        assert!(
            after["revoked_devices"]
                .as_array()
                .unwrap()
                .contains(&device.clone().into())
        );
        for service in ["ops", "office"] {
            assert!(
                !f.state
                    .permits(&device, &host.peer_id().to_string(), service, "manage")
            );
        }
    }
    for id in ["ops-access", "office-access", "old-access"] {
        let mut expected = before["permissions"][id].clone();
        expected["revoked"] = true.into();
        assert_eq!(after["permissions"][id], expected);
    }
    assert_eq!(
        after["permissions"]["unrelated-access"],
        before["permissions"]["unrelated-access"]
    );
    assert!(f.state.permits(
        &f.roots[1].peer_id().to_string(),
        &host.peer_id().to_string(),
        "office",
        "manage"
    ));
    assert_eq!(
        f.state.checkpoint().head,
        digest(&serde_json::to_vec(&record).unwrap())
    );
}

#[test]
fn partial_membership_revocation_revokes_only_that_clubs_permissions() {
    let (mut f, devices, host) = membership_revocation_fixture();
    let record = f.record(
        TrustAction::ConfirmMember {
            member: "person".into(),
            club: "club-1".into(),
            device: None,
            evidence: "manual".into(),
            verifier: None,
        },
        &[&f.roots[1]],
    );
    f.state.apply(&record).unwrap();
    let before = serde_json::to_value(&f.state).unwrap();
    let mut previous = None;
    // Repeating a partial revocation must also preserve access in the remaining club.
    for _ in 0..2 {
        let record = f.record(
            TrustAction::RevokeMembership {
                member: "person".into(),
                club: "club-0".into(),
            },
            &[&f.roots[0]],
        );
        f.state.apply(&record).unwrap();
        assert!(!f.state.is_member("person", "club-0"));
        assert!(f.state.is_member("person", "club-1"));
        let after = serde_json::to_value(&f.state).unwrap();
        for field in ["members", "devices", "revoked_devices"] {
            assert_eq!(after[field], before[field], "{field}");
        }
        let mut expected = before["permissions"].clone();
        for id in ["ops-access", "old-access"] {
            expected[id]["revoked"] = true.into();
        }
        assert_eq!(after["permissions"], expected);
        assert_eq!(
            f.state.checkpoint().head,
            digest(&serde_json::to_vec(&record).unwrap())
        );
        let mut facts = after.clone();
        facts.as_object_mut().unwrap().remove("checkpoint");
        if let Some(previous) = &previous {
            assert_eq!(&facts, previous);
        }
        previous = Some(facts);
        for device in &devices {
            assert_eq!(
                f.state.member_for_device(&device.peer_id().to_string()),
                Some("person")
            );
            for (service, allowed) in [("ops", false), ("office", true)] {
                assert_eq!(
                    f.state.permits(
                        &device.peer_id().to_string(),
                        &host.peer_id().to_string(),
                        service,
                        "manage"
                    ),
                    allowed
                );
            }
        }
    }
    let record = f.record(
        TrustAction::RevokeMembership {
            member: "person".into(),
            club: "club-1".into(),
        },
        &[&f.roots[1]],
    );
    f.state.apply(&record).unwrap();
    for device in &devices {
        assert_eq!(
            f.state.member_for_device(&device.peer_id().to_string()),
            None
        );
        assert!(!f.state.permits(
            &device.peer_id().to_string(),
            &host.peer_id().to_string(),
            "ops",
            "manage"
        ));
    }
    let after = serde_json::to_value(&f.state).unwrap();
    for id in ["ops-access", "office-access", "old-access"] {
        assert_eq!(after["permissions"][id]["revoked"], true);
    }
}

#[test]
fn partial_chair_membership_revocation_revokes_club_service_access() {
    let (mut f, _, host) = membership_revocation_fixture();
    let record = f.record(
        TrustAction::ConfirmMember {
            member: "founder-0".into(),
            club: "club-1".into(),
            device: None,
            evidence: "manual".into(),
            verifier: None,
        },
        &[&f.roots[1]],
    );
    f.state.apply(&record).unwrap();
    let record = f.record(
        TrustAction::GrantPermission {
            id: "chair-office-access".into(),
            member: "founder-0".into(),
            service: "office".into(),
            permission: "manage".into(),
        },
        &[&f.roots[1]],
    );
    f.state.apply(&record).unwrap();
    let device = f.roots[0].peer_id().to_string();
    let audience = host.peer_id().to_string();
    assert!(f.state.permits(&device, &audience, "ops", "manage"));
    assert!(f.state.permits(&device, &audience, "office", "manage"));
    let record = f.record(
        TrustAction::RevokeMembership {
            member: "founder-0".into(),
            club: "club-0".into(),
        },
        &[&f.roots[0]],
    );
    f.state.apply(&record).unwrap();
    assert!(!f.state.is_member("founder-0", "club-0"));
    assert!(f.state.is_member("founder-0", "club-1"));
    assert_eq!(f.state.member_for_device(&device), Some("founder-0"));
    assert!(!f.state.permits(&device, &audience, "ops", "manage"));
    assert!(f.state.permits(&device, &audience, "office", "manage"));
    let after = serde_json::to_value(&f.state).unwrap();
    assert_eq!(
        after["permissions"]["unrelated-ops-access"]["revoked"],
        true
    );
    assert_eq!(after["permissions"]["ops-access"]["revoked"], false);
    assert_eq!(
        after["permissions"]["chair-office-access"]["revoked"],
        false
    );
    assert_eq!(f.state.chairs()["club-0"], "founder-0");
}

#[test]
fn membership_revocation_is_idempotent_and_still_requires_the_club_chair() {
    let (mut f, _, _) = membership_revocation_fixture();
    let action = TrustAction::RevokeMembership {
        member: "person".into(),
        club: "club-0".into(),
    };
    let record = f.record(action.clone(), &[&f.roots[0]]);
    f.state.apply(&record).unwrap();
    let mut before = serde_json::to_value(&f.state).unwrap();
    let record = f.record(action.clone(), &[&f.roots[1]]);
    assert!(f.state.apply(&record).is_err());
    assert_eq!(serde_json::to_value(&f.state).unwrap(), before);
    let record = f.record(
        TrustAction::RevokeMembership {
            member: "unknown".into(),
            club: "club-0".into(),
        },
        &[&f.roots[0]],
    );
    assert!(f.state.apply(&record).is_err());
    assert_eq!(serde_json::to_value(&f.state).unwrap(), before);
    let record = f.record(action, &[&f.roots[0]]);
    f.state.apply(&record).unwrap();
    assert_eq!(
        f.state.checkpoint().sequence,
        before["checkpoint"]["sequence"].as_u64().unwrap() + 1
    );
    assert_eq!(
        f.state.checkpoint().head,
        digest(&serde_json::to_vec(&record).unwrap())
    );
    let mut after = serde_json::to_value(&f.state).unwrap();
    before.as_object_mut().unwrap().remove("checkpoint");
    after.as_object_mut().unwrap().remove("checkpoint");
    assert_eq!(after, before);
    assert_eq!(
        digest(&serde_json::to_vec(&after).unwrap()),
        digest(&serde_json::to_vec(&before).unwrap())
    );
}

impl Fixture {
    fn new() -> Self {
        let roots: Vec<_> = (0..3).map(|_| Identity::generate()).collect();
        let genesis = TrustGenesis {
            namespace: protocol::Namespace::jlucraft(),
            quorum: 2,
            founders: roots
                .iter()
                .enumerate()
                .map(|(i, k)| TrustFounder {
                    member: format!("founder-{i}"),
                    club: format!("club-{i}"),
                    public_key: k.public_key().encode_protobuf(),
                })
                .collect(),
        };
        let state =
            TrustState::new(&genesis, &TrustState::genesis_digest(&genesis).unwrap()).unwrap();
        Self {
            roots,
            genesis,
            state,
        }
    }
    fn record(&self, action: TrustAction, keys: &[&Identity]) -> TrustRecord {
        let mut r = self.state.draft(action);
        for k in keys {
            trust::sign_with_namespace(&mut r, k, &protocol::Namespace::jlucraft()).unwrap();
        }
        r
    }
    fn member(&mut self, id: &str, key: &Identity) {
        let r = self.record(
            TrustAction::ConfirmMember {
                member: id.into(),
                club: "club-0".into(),
                device: Some(key.peer_id().to_string()),
                evidence: "manual".into(),
                verifier: None,
            },
            &[&self.roots[0], key],
        );
        self.state.apply(&r).unwrap();
    }
}
#[test]
fn manual_membership_issuance_needs_the_club_chair_and_device_possession() {
    let mut f = Fixture::new();
    let applicant = Identity::generate();
    let action = TrustAction::ConfirmMember {
        member: "manual-member".into(),
        club: "club-0".into(),
        device: Some(applicant.peer_id().to_string()),
        evidence: "manual".into(),
        verifier: None,
    };
    for keys in [
        vec![&applicant],
        vec![&f.roots[0]],
        vec![&f.roots[1], &applicant],
    ] {
        let before = serde_json::to_value(&f.state).unwrap();
        let record = f.record(action.clone(), &keys);
        assert!(f.state.apply(&record).is_err());
        assert_eq!(serde_json::to_value(&f.state).unwrap(), before);
    }
    let record = f.record(action, &[&f.roots[0], &applicant]);
    f.state.apply(&record).unwrap();
    assert!(f.state.is_member("manual-member", "club-0"));

    // An existing identity can receive another club's membership without rebinding a device.
    let action = TrustAction::ConfirmMember {
        member: "manual-member".into(),
        club: "club-1".into(),
        device: None,
        evidence: "manual".into(),
        verifier: None,
    };
    let record = f.record(action.clone(), &[&applicant]);
    assert!(f.state.apply(&record).is_err());
    let record = f.record(action, &[&f.roots[1]]);
    f.state.apply(&record).unwrap();
    assert!(f.state.is_member("manual-member", "club-1"));
    assert_eq!(
        f.state.member_for_device(&applicant.peer_id().to_string()),
        Some("manual-member")
    );
}

#[test]
fn stable_identity_separate_membership_permissions_and_chair_authority() {
    let mut f = Fixture::new();
    let old = Identity::generate();
    let new = Identity::generate();
    let host = Identity::generate();
    f.member("member-a", &old);
    let r = f.record(
        TrustAction::ConfirmMember {
            member: "member-a".into(),
            club: "club-1".into(),
            device: None,
            evidence: "manual".into(),
            verifier: None,
        },
        &[&f.roots[1]],
    );
    f.state.apply(&r).unwrap();
    let r = f.record(
        TrustAction::RegisterService {
            service: "ops".into(),
            audience: host.peer_id().to_string(),
            club: "club-0".into(),
        },
        &[&f.roots[0], &host],
    );
    f.state.apply(&r).unwrap();
    let r = f.record(
        TrustAction::GrantPermission {
            id: "admin-a".into(),
            member: "member-a".into(),
            service: "ops".into(),
            permission: "manage".into(),
        },
        &[&f.roots[0]],
    );
    f.state.apply(&r).unwrap();
    let r = f.record(
        TrustAction::BindDevice {
            member: "member-a".into(),
            device: new.peer_id().to_string(),
        },
        &[&old, &new],
    );
    f.state.apply(&r).unwrap();
    let r = f.record(
        TrustAction::RevokeDevice {
            member: "member-a".into(),
            device: old.peer_id().to_string(),
        },
        &[&new],
    );
    f.state.apply(&r).unwrap();
    assert_eq!(
        f.state.member_for_device(&new.peer_id().to_string()),
        Some("member-a")
    );
    assert_eq!(f.state.member_for_device(&old.peer_id().to_string()), None);
    assert!(f.state.permits(
        &new.peer_id().to_string(),
        &host.peer_id().to_string(),
        "ops",
        "manage"
    ));
    let r = f.record(
        TrustAction::RevokeMembership {
            member: "member-a".into(),
            club: "club-0".into(),
        },
        &[&f.roots[0]],
    );
    f.state.apply(&r).unwrap();
    assert!(!f.state.permits(
        &new.peer_id().to_string(),
        &host.peer_id().to_string(),
        "ops",
        "manage"
    ));
    let r = f.record(
        TrustAction::RevokePermission {
            id: "admin-a".into(),
        },
        &[&f.roots[0]],
    );
    f.state.apply(&r).unwrap();
    assert!(!f.state.permits(
        &new.peer_id().to_string(),
        &host.peer_id().to_string(),
        "ops",
        "manage"
    ));
    assert_eq!(
        f.state.member_for_device(&new.peer_id().to_string()),
        Some("member-a")
    );
    let r = f.record(
        TrustAction::RevokeMembership {
            member: "founder-0".into(),
            club: "club-0".into(),
        },
        &[&f.roots[0]],
    );
    f.state.apply(&r).unwrap();
    assert_eq!(f.state.chairs()["club-0"], "founder-0");
}
#[test]
fn signatures_bind_history_and_automatic_verifier_cannot_restore_revoked_membership() {
    let mut f = Fixture::new();
    let verifier = Identity::generate();
    let member = Identity::generate();
    let r = f.record(
        TrustAction::AuthorizeVerifier {
            id: "skin".into(),
            club: "club-0".into(),
            device: verifier.peer_id().to_string(),
            evidence: ["email".into()].into(),
        },
        &[&f.roots[0]],
    );
    f.state.apply(&r).unwrap();
    let action = TrustAction::ConfirmMember {
        member: "person".into(),
        club: "club-0".into(),
        device: Some(member.peer_id().to_string()),
        evidence: "email".into(),
        verifier: Some("skin".into()),
    };
    let r = f.record(action.clone(), &[&verifier, &member]);
    let mut altered = r.clone();
    altered.federation = "other".into();
    assert!(f.state.apply(&altered).is_err());
    let mut altered = r.clone();
    altered.previous = "0".repeat(64);
    assert!(f.state.apply(&altered).is_err());
    f.state.apply(&r).unwrap();
    assert!(f.state.apply(&r).is_err());
    let r = f.record(
        TrustAction::RevokeMembership {
            member: "person".into(),
            club: "club-0".into(),
        },
        &[&f.roots[0]],
    );
    f.state.apply(&r).unwrap();
    let r = f.record(action.clone(), &[&verifier, &member]);
    assert!(f.state.apply(&r).is_err());
    let r = f.record(
        TrustAction::ConfirmMember {
            member: "person".into(),
            club: "club-0".into(),
            device: None,
            evidence: "manual".into(),
            verifier: None,
        },
        &[&f.roots[0]],
    );
    f.state.apply(&r).unwrap();
    assert!(f.state.is_member("person", "club-0"));
    assert_eq!(
        f.state.member_for_device(&member.peer_id().to_string()),
        None
    );
    let r = f.record(
        TrustAction::BindDevice {
            member: "founder-1".into(),
            device: verifier.peer_id().to_string(),
        },
        &[&f.roots[0], &verifier],
    );
    assert!(f.state.apply(&r).is_err());
    let mut json = serde_json::to_value(&r).unwrap();
    json["action"]["expires_at"] = serde_json::json!(10);
    assert!(serde_json::from_value::<TrustRecord>(json).is_err());
}
#[test]
fn durable_prefix_rejects_rollback_fork_and_partial_tail() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity.jsonl");
    let pin = f.state.checkpoint().genesis.clone();
    let mut log =
        TrustLog::open_with_namespace(&path, &f.genesis, &pin, protocol::Namespace::jlucraft())
            .unwrap();
    let view = log.view(Duration::from_secs(60)).unwrap();
    assert!(view.state().is_err());
    log.mark_current().unwrap();
    assert!(view.state().is_ok());
    let r = f.record(
        TrustAction::RevokeMembership {
            member: "founder-0".into(),
            club: "club-0".into(),
        },
        &[&f.roots[0]],
    );
    log.append(r).unwrap();
    log.mark_current().unwrap();
    let checkpoint = log.state().checkpoint().clone();
    let state = serde_json::to_vec(log.state()).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    drop(log);
    assert!(view.state().is_err());
    let log =
        TrustLog::open_with_namespace(&path, &f.genesis, &pin, protocol::Namespace::jlucraft())
            .unwrap();
    assert_eq!(log.state().checkpoint(), &checkpoint);
    assert_eq!(serde_json::to_vec(log.state()).unwrap(), state);
    drop(log);
    std::fs::write(&path, b"").unwrap();
    assert!(
        TrustLog::open_with_namespace(&path, &f.genesis, &pin, protocol::Namespace::jlucraft())
            .is_err()
    );
    std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
    assert!(
        TrustLog::open_with_namespace(&path, &f.genesis, &pin, protocol::Namespace::jlucraft())
            .is_err()
    );
    std::fs::write(&path, &bytes).unwrap();
    let log =
        TrustLog::open_with_namespace(&path, &f.genesis, &pin, protocol::Namespace::jlucraft())
            .unwrap();
    assert!(
        log.page(&TrustCheckpoint {
            head: "0".repeat(64),
            ..checkpoint
        })
        .is_err()
    );
}

#[test]
fn business_history_replays_identity_at_action_time() {
    use journal::journal::{Command, Journal, SignedCommand, TrustedCommand};
    use state::{EmptyDomain, State, governance::Action};
    let mut f = Fixture::new();
    let old = Identity::generate();
    let phone = Identity::generate();
    let host = Identity::generate();
    let dir = tempfile::tempdir().unwrap();
    let mut identity_log = TrustLog::open_with_namespace(
        &dir.path().join("identity.jsonl"),
        &f.genesis,
        &f.state.checkpoint().genesis,
        protocol::Namespace::jlucraft(),
    )
    .unwrap();
    let actions = [
        TrustAction::ConfirmMember {
            member: "person".into(),
            club: "club-0".into(),
            device: Some(phone.peer_id().to_string()),
            evidence: "manual".into(),
            verifier: None,
        },
        TrustAction::RegisterService {
            service: "office".into(),
            audience: host.peer_id().to_string(),
            club: "club-0".into(),
        },
        TrustAction::GrantPermission {
            id: "office-admin".into(),
            member: "person".into(),
            service: "office".into(),
            permission: "admin".into(),
        },
    ];
    for action in actions {
        let r = f.record(action, &[&f.roots[0], &phone, &host]);
        identity_log.append(r.clone()).unwrap();
        f.state.apply(&r).unwrap();
    }
    let binding = TrustBusinessBinding {
        genesis: f.state.checkpoint().genesis.clone(),
        namespace: "office".into(),
        audience: host.peer_id().to_string(),
        service: "office".into(),
        club: "club-0".into(),
    };
    let genesis = State::<EmptyDomain>::new(binding).unwrap();
    let path = dir.path().join("business.json");
    let mut business =
        Journal::open_with_namespace(&path, genesis.clone(), protocol::Namespace::jlucraft())
            .unwrap();
    let command = SignedCommand::sign_with_namespace::<EmptyDomain>(
        &phone,
        TrustedCommand {
            genesis: business.genesis_hash().into(),
            previous: business.head().unwrap(),
            identity: f.state.checkpoint().clone(),
            command: Command {
                revision: 0,
                expires_ms: 100,
                action: Action::SetMemberRoles {
                    member: "person".into(),
                    roles: ["reviewer".into()].into(),
                },
            },
        },
        &protocol::Namespace::jlucraft(),
    )
    .unwrap();
    business
        .execute(
            command,
            identity_log
                .history_since(business.identity_checkpoint())
                .unwrap(),
            &f.state,
            3,
        )
        .unwrap();
    assert_eq!(
        business.state().members["person"].roles,
        ["reviewer".into()].into()
    );
    let unchanged_history = identity_log
        .history_since(business.identity_checkpoint())
        .unwrap();
    assert!(unchanged_history.records.is_empty());
    let second = SignedCommand::sign_with_namespace::<EmptyDomain>(
        &phone,
        TrustedCommand {
            genesis: business.genesis_hash().into(),
            previous: business.head().unwrap(),
            identity: f.state.checkpoint().clone(),
            command: Command {
                revision: 1,
                expires_ms: 100,
                action: Action::AnchorDigest {
                    id: "incremental".into(),
                    digest: "b".repeat(64),
                },
            },
        },
        &protocol::Namespace::jlucraft(),
    )
    .unwrap();
    business
        .execute(second, unchanged_history, &f.state, 3)
        .unwrap();
    let persisted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(
        !persisted[0]["identity"]["records"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        persisted[1]["identity"]["records"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let r = f.record(
        TrustAction::RevokePermission {
            id: "office-admin".into(),
        },
        &[&f.roots[0]],
    );
    identity_log.append(r.clone()).unwrap();
    f.state.apply(&r).unwrap();
    let denied = SignedCommand::sign_with_namespace::<EmptyDomain>(
        &phone,
        TrustedCommand {
            genesis: business.genesis_hash().into(),
            previous: business.head().unwrap(),
            identity: f.state.checkpoint().clone(),
            command: Command {
                revision: 2,
                expires_ms: 100,
                action: Action::AnchorDigest {
                    id: "denied".into(),
                    digest: "a".repeat(64),
                },
            },
        },
        &protocol::Namespace::jlucraft(),
    )
    .unwrap();
    assert!(
        business
            .execute(
                denied,
                identity_log
                    .history_since(business.identity_checkpoint())
                    .unwrap(),
                &f.state,
                4
            )
            .is_err()
    );
    let expected = business.state().clone();
    drop(business);
    let replay =
        Journal::open_with_namespace(&path, genesis, protocol::Namespace::jlucraft()).unwrap();
    assert_eq!(replay.state(), &expected);
    assert!(
        !replay
            .state()
            .can_read(&old.peer_id().to_string(), &f.state)
    );
}

#[tokio::test]
async fn network_sync_and_live_permission_revocation_use_one_identity_log() {
    use futures::AsyncReadExt;
    use std::sync::Arc;
    use tokio::sync::Mutex;
    let mut f = Fixture::new();
    let host_key = Identity::generate();
    let user = Identity::generate();
    let service = node::ServiceId::new();
    let dir = tempfile::tempdir().unwrap();
    let mut log = TrustLog::open_with_namespace(
        &dir.path().join("source.jsonl"),
        &f.genesis,
        &f.state.checkpoint().genesis,
        protocol::Namespace::jlucraft(),
    )
    .unwrap();
    for action in [
        TrustAction::ConfirmMember {
            member: "person".into(),
            club: "club-0".into(),
            device: Some(user.peer_id().to_string()),
            evidence: "manual".into(),
            verifier: None,
        },
        TrustAction::RegisterService {
            service: service.to_string(),
            audience: host_key.peer_id().to_string(),
            club: "club-0".into(),
        },
        TrustAction::GrantPermission {
            id: "manage".into(),
            member: "person".into(),
            service: service.to_string(),
            permission: "manage".into(),
        },
    ] {
        let r = f.record(action, &[&f.roots[0], &user, &host_key]);
        f.state.apply(&r).unwrap();
        log.append(r).unwrap();
    }
    log.mark_current().unwrap();
    let view = log.view(Duration::from_secs(60)).unwrap();
    let log = Arc::new(Mutex::new(log));
    let mut server = node::Node::start(
        host_key,
        node::NodeConfig::new(protocol::Namespace::jlucraft()),
    )
    .await
    .unwrap();
    let mut incoming = server.take_incoming().unwrap();
    let server = Arc::new(server);
    let authority = server.clone();
    let source = log.clone();
    let task = tokio::spawn(async move { authority::trust::serve(&authority, source, true).await });
    server
        .publish(node::Service {
            id: service,
            name: "ops".into(),
            protocol: OPS_PROTOCOL.into(),
            metadata: vec![],
            access: node::AccessPolicy::Trust {
                view: view.clone(),
                requirement: TrustRequirement {
                    clubs: Default::default(),
                    permission: Some("manage".into()),
                },
            },
        })
        .await
        .unwrap();
    let client = node::Node::start(user, node::NodeConfig::new(protocol::Namespace::jlucraft()))
        .await
        .unwrap();
    client.dial(server.addresses()[0].clone()).await.unwrap();
    let cache = Mutex::new(
        TrustLog::open_with_namespace(
            &dir.path().join("cache.jsonl"),
            &f.genesis,
            &f.state.checkpoint().genesis,
            protocol::Namespace::jlucraft(),
        )
        .unwrap(),
    );
    authority::trust::synchronize(&client, server.peer_id(), &cache)
        .await
        .unwrap();
    assert_eq!(
        cache.lock().await.state().checkpoint(),
        f.state.checkpoint()
    );
    let mut stream = client
        .open_service(server.peer_id(), service)
        .await
        .unwrap();
    let mut accepted = incoming.recv().await.unwrap();
    let read = tokio::spawn(async move {
        let mut byte = [0];
        accepted.stream.read(&mut byte).await
    });
    let r = f.record(
        TrustAction::RevokePermission {
            id: "manage".into(),
        },
        &[&f.roots[0]],
    );
    log.lock().await.append(r).unwrap();
    log.lock().await.mark_current().unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), read)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert!(
        client
            .open_service(server.peer_id(), service)
            .await
            .is_err()
    );
    let mut byte = [0];
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte)).await;
    log.lock().await.mark_stale();
    assert!(matches!(
        client.open_service(server.peer_id(), service).await,
        Err(node::Error::AuthorityUnavailable)
    ));
    task.abort();
    let _ = task.await;
    drop(stream);
    drop(incoming);
    drop(cache);
    drop(log);
    drop(view);
    client.shutdown().await.unwrap();
    Arc::try_unwrap(server)
        .ok()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

#[test]
fn identity_client_json_accepts_operations_and_rejects_unknown_fields() {
    let f = Fixture::new();
    let mut input = serde_json::json!({"config": {"namespace":{"organization":"jlucraft","version":1}, "genesis": f.genesis,
        "genesis_hash": f.state.checkpoint().genesis, "log": "/tmp/unused-identity-test",
        "peer": f.roots[0].peer_id().to_string(), "address": "/ip4/127.0.0.1/tcp/1"},
        "operation": "sync"});
    assert!(serde_json::from_value::<client::trust::Input>(input.clone()).is_ok());
    input["expires_at"] = serde_json::json!(1);
    assert!(serde_json::from_value::<client::trust::Input>(input).is_err());
}
#[test]
fn succession_votes_survive_interleaving_but_not_a_replaced_chair_epoch() {
    let mut f = Fixture::new();
    let successor = Identity::generate();
    f.member("successor", &successor);
    let mut chairs = f.state.chairs().clone();
    chairs.insert("club-0".into(), "successor".into());
    for id in ["election", "obsolete"] {
        let r = f.record(
            TrustAction::ProposeSuccession {
                id: id.into(),
                chairs: chairs.clone(),
                quorum: 2,
            },
            &[&f.roots[0]],
        );
        f.state.apply(&r).unwrap();
    }
    let vote = |id: &str| TrustAction::ApproveSuccession { id: id.into() };
    let r = f.record(vote("election"), &[&f.roots[0], &successor]);
    f.state.apply(&r).unwrap();
    let unrelated = Identity::generate();
    f.member("another-person", &unrelated);
    let execute = TrustAction::ExecuteSuccession {
        id: "election".into(),
    };
    let r = f.record(execute.clone(), &[&f.roots[0]]);
    assert!(f.state.apply(&r).is_err());
    // A second device of the same chair is not a second vote.
    let second_phone = Identity::generate();
    let r = f.record(
        TrustAction::BindDevice {
            member: "founder-0".into(),
            device: second_phone.peer_id().to_string(),
        },
        &[&f.roots[0], &second_phone],
    );
    f.state.apply(&r).unwrap();
    let r = f.record(vote("election"), &[&second_phone]);
    f.state.apply(&r).unwrap();
    let r = f.record(execute.clone(), &[&f.roots[0]]);
    assert!(f.state.apply(&r).is_err());
    let r = f.record(vote("election"), &[&f.roots[1]]);
    f.state.apply(&r).unwrap();
    let r = f.record(execute, &[&f.roots[1]]);
    f.state.apply(&r).unwrap();
    assert_eq!(f.state.chairs()["club-0"], "successor");
    assert!(f.state.is_member("founder-0", "club-0"));
    let r = f.record(vote("obsolete"), &[&f.roots[1]]);
    assert!(f.state.apply(&r).is_err());
}

#[test]
fn succession_proposal_requires_a_sitting_chair_and_confirmed_members() {
    let mut f = Fixture::new();
    let successor = Identity::generate();
    let outsider = Identity::generate();
    f.member("successor", &successor);
    f.member("outsider", &outsider);
    let mut chairs = f.state.chairs().clone();
    chairs.insert("club-0".into(), "successor".into());
    let propose = |id: &str| TrustAction::ProposeSuccession {
        id: id.into(),
        chairs: chairs.clone(),
        quorum: 2,
    };
    let r = f.record(propose("outsider"), &[&outsider]);
    assert!(
        f.state.apply(&r).is_err(),
        "a member who is not a chair cannot open a succession"
    );
    let r = f.record(propose("self"), &[&successor, &outsider]);
    assert!(
        f.state.apply(&r).is_err(),
        "the incoming chair cannot open the succession alone"
    );
    let r = f.record(propose("election"), &[&f.roots[0]]);
    f.state.apply(&r).unwrap();
    let r = f.record(propose("election"), &[&f.roots[0]]);
    assert!(
        f.state.apply(&r).is_err(),
        "a pending succession id cannot be reopened"
    );
}

#[test]
fn succession_proposal_rejects_bad_quorum_and_unknown_chairs() {
    let mut f = Fixture::new();
    let successor = Identity::generate();
    f.member("successor", &successor);
    let mut candidate = f.state.chairs().clone();
    candidate.insert("club-0".into(), "successor".into());
    let propose = |id: &str, chairs: BTreeMap<String, String>, quorum: usize| {
        TrustAction::ProposeSuccession {
            id: id.into(),
            chairs,
            quorum,
        }
    };
    for (id, chairs, quorum) in [
        ("weak-quorum", candidate.clone(), 1usize),
        ("quorum-over-seats", candidate.clone(), 4),
        ("no-seats", BTreeMap::new(), 1),
    ] {
        let r = f.record(propose(id, chairs, quorum), &[&f.roots[0]]);
        assert!(f.state.apply(&r).is_err(), "{id}");
    }
    let mut ghost = candidate.clone();
    ghost.insert("club-2".into(), "ghost".into());
    let r = f.record(propose("ghost", ghost, 2), &[&f.roots[0]]);
    assert!(
        f.state.apply(&r).is_err(),
        "a member without a confirmed identity cannot become a chair"
    );
    let mut invalid_club = candidate.clone();
    invalid_club.insert(String::new(), "successor".into());
    let r = f.record(propose("invalid-club", invalid_club, 3), &[&f.roots[0]]);
    assert!(
        f.state.apply(&r).is_err(),
        "a club identifier must be well formed"
    );
}

#[test]
fn succession_approval_and_execution_require_chair_votes_and_acceptance() {
    let mut f = Fixture::new();
    let successor = Identity::generate();
    let plain = Identity::generate();
    f.member("successor", &successor);
    f.member("plain", &plain);
    let mut chairs = f.state.chairs().clone();
    chairs.insert("club-0".into(), "successor".into());
    let r = f.record(
        TrustAction::ProposeSuccession {
            id: "election".into(),
            chairs,
            quorum: 2,
        },
        &[&f.roots[0]],
    );
    f.state.apply(&r).unwrap();
    let vote = || TrustAction::ApproveSuccession {
        id: "election".into(),
    };
    let execute = || TrustAction::ExecuteSuccession {
        id: "election".into(),
    };
    let r = f.record(vote(), &[&plain]);
    assert!(
        f.state.apply(&r).is_err(),
        "only sitting chairs count as approvers"
    );
    let r = f.record(vote(), &[&f.roots[0]]);
    f.state.apply(&r).unwrap();
    let r = f.record(execute(), &[&f.roots[0]]);
    assert!(
        f.state.apply(&r).is_err(),
        "one approval is below the quorum"
    );
    let r = f.record(vote(), &[&f.roots[1]]);
    f.state.apply(&r).unwrap();
    let r = f.record(execute(), &[&f.roots[0]]);
    assert!(
        f.state.apply(&r).is_err(),
        "the incoming chair has not accepted the seat"
    );
    let r = f.record(vote(), &[&successor]);
    f.state.apply(&r).unwrap();
    let r = f.record(execute(), &[&f.roots[1]]);
    f.state.apply(&r).unwrap();
    assert_eq!(f.state.chairs()["club-0"], "successor");
    assert!(f.state.is_member("founder-0", "club-0"));
    let r = f.record(vote(), &[&f.roots[2]]);
    assert!(
        f.state.apply(&r).is_err(),
        "a closed succession cannot collect votes"
    );
    let r = f.record(execute(), &[&f.roots[2]]);
    assert!(
        f.state.apply(&r).is_err(),
        "a closed succession cannot execute twice"
    );
}

#[test]
fn succession_cancel_needs_the_chair_majority_and_a_cancelled_id_is_dead() {
    let mut f = Fixture::new();
    let successor = Identity::generate();
    f.member("successor", &successor);
    let mut chairs = f.state.chairs().clone();
    chairs.insert("club-0".into(), "successor".into());
    let r = f.record(
        TrustAction::ProposeSuccession {
            id: "election".into(),
            chairs,
            quorum: 2,
        },
        &[&f.roots[0]],
    );
    f.state.apply(&r).unwrap();
    let cancel = || TrustAction::CancelSuccession {
        id: "election".into(),
    };
    let r = f.record(cancel(), &[&f.roots[0]]);
    assert!(
        f.state.apply(&r).is_err(),
        "one chair is not the chair majority"
    );
    let r = f.record(cancel(), &[&f.roots[0], &f.roots[1]]);
    f.state.apply(&r).unwrap();
    let r = f.record(
        TrustAction::ApproveSuccession {
            id: "election".into(),
        },
        &[&f.roots[0]],
    );
    assert!(
        f.state.apply(&r).is_err(),
        "a cancelled succession cannot be approved"
    );
    let r = f.record(
        TrustAction::ExecuteSuccession {
            id: "election".into(),
        },
        &[&f.roots[0], &f.roots[1]],
    );
    assert!(
        f.state.apply(&r).is_err(),
        "a cancelled succession cannot execute"
    );
}

#[test]
fn genesis_rejects_an_empty_duplicate_or_unpinned_founder_roster() {
    let first = Identity::generate();
    let second = Identity::generate();
    let founder = |member: &str, club: &str, key: &Identity| TrustFounder {
        member: member.into(),
        club: club.into(),
        public_key: key.public_key().encode_protobuf(),
    };
    let pinned = |genesis: &TrustGenesis| TrustState::genesis_digest(genesis).unwrap();
    let empty = TrustGenesis {
        namespace: protocol::Namespace::jlucraft(),
        quorum: 1,
        founders: vec![],
    };
    assert!(TrustState::new(&empty, &pinned(&empty)).is_err());
    let duplicate_club = TrustGenesis {
        namespace: protocol::Namespace::jlucraft(),
        quorum: 1,
        founders: vec![
            founder("first", "club-0", &first),
            founder("second", "club-0", &second),
        ],
    };
    assert!(TrustState::new(&duplicate_club, &pinned(&duplicate_club)).is_err());
    let invalid_club = TrustGenesis {
        namespace: protocol::Namespace::jlucraft(),
        quorum: 1,
        founders: vec![founder("first", "", &first)],
    };
    assert!(TrustState::new(&invalid_club, &pinned(&invalid_club)).is_err());
    let weak_quorum = TrustGenesis {
        namespace: protocol::Namespace::jlucraft(),
        quorum: 1,
        founders: vec![
            founder("first", "club-0", &first),
            founder("second", "club-1", &second),
            founder("third", "club-2", &Identity::generate()),
        ],
    };
    assert!(TrustState::new(&weak_quorum, &pinned(&weak_quorum)).is_err());
    let valid = TrustGenesis {
        namespace: protocol::Namespace::jlucraft(),
        quorum: 2,
        founders: vec![
            founder("first", "club-0", &first),
            founder("second", "club-1", &second),
            founder("third", "club-2", &Identity::generate()),
        ],
    };
    assert!(TrustState::new(&valid, &pinned(&valid)).is_ok());
    assert!(
        TrustState::new(&valid, &"0".repeat(64)).is_err(),
        "the founder roster is only accepted with its pinned digest"
    );
}
#[test]
fn global_recovery_and_service_registration_require_independent_authority() {
    let mut f = Fixture::new();
    let member = Identity::generate();
    let replacement = Identity::generate();
    f.member("person", &member);
    let action = TrustAction::BindDevice {
        member: "person".into(),
        device: replacement.peer_id().to_string(),
    };
    let r = f.record(action.clone(), &[&f.roots[0], &replacement]);
    assert!(f.state.apply(&r).is_err());
    let r = f.record(action, &[&f.roots[0], &f.roots[1], &replacement]);
    f.state.apply(&r).unwrap();
    let action = TrustAction::RegisterService {
        service: "unclaimed".into(),
        audience: replacement.peer_id().to_string(),
        club: "club-0".into(),
    };
    let r = f.record(action.clone(), &[&f.roots[0]]);
    assert!(f.state.apply(&r).is_err());
    let r = f.record(action, &[&f.roots[0], &replacement]);
    f.state.apply(&r).unwrap();
}

#[cfg(feature = "consensus")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicated_business_replays_signatures_across_failover_and_revocation() {
    use authority::consensus::{Cluster, Peer, Store};
    use node::{Node, NodeConfig};
    use state::{EmptyDomain, State, governance::Action};
    use std::sync::Arc;
    use tokio::{
        sync::Mutex,
        time::{sleep, timeout},
    };
    let dir = tempfile::tempdir().unwrap();
    let old = Identity::generate();
    let phone = Identity::generate();
    let host = Identity::generate();
    let mut f = Fixture::new();
    let mut log = TrustLog::open_with_namespace(
        &dir.path().join("identity"),
        &f.genesis,
        &f.state.checkpoint().genesis,
        protocol::Namespace::jlucraft(),
    )
    .unwrap();
    for action in [
        TrustAction::ConfirmMember {
            member: "operator".into(),
            club: "club-0".into(),
            device: Some(phone.peer_id().to_string()),
            evidence: "manual".into(),
            verifier: None,
        },
        TrustAction::RegisterService {
            service: "office".into(),
            audience: host.peer_id().to_string(),
            club: "club-0".into(),
        },
        TrustAction::GrantPermission {
            id: "admin".into(),
            member: "operator".into(),
            service: "office".into(),
            permission: "admin".into(),
        },
    ] {
        let record = f.record(action, &[&f.roots[0], &phone, &host]);
        log.append(record.clone()).unwrap();
        f.state.apply(&record).unwrap();
    }
    log.mark_current().unwrap();
    let view = log.view(Duration::from_secs(120)).unwrap();
    let log = Arc::new(Mutex::new(log));
    let mut nodes = Vec::new();
    for key in [host.clone(), Identity::generate(), Identity::generate()] {
        nodes.push(Arc::new(
            Node::start(key, NodeConfig::new(protocol::Namespace::jlucraft()))
                .await
                .unwrap(),
        ));
    }
    let peers: BTreeMap<_, _> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            (
                (i + 1) as u64,
                Peer {
                    peer: n.peer_id().to_string(),
                    addresses: n.addresses().iter().map(ToString::to_string).collect(),
                },
            )
        })
        .collect();
    let genesis = State::<EmptyDomain>::new(TrustBusinessBinding {
        genesis: f.state.checkpoint().genesis.clone(),
        namespace: "office".into(),
        service: "office".into(),
        audience: host.peer_id().to_string(),
        club: "club-0".into(),
    })
    .unwrap();
    let mut clusters = Vec::new();
    let mut tasks = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        let cluster = Cluster::start(
            (i + 1) as u64,
            node.clone(),
            &dir.path().join(format!("raft-{i}")),
            genesis.clone(),
            peers.clone(),
            (log.clone(), view.clone()),
        )
        .await
        .unwrap();
        tasks.push(tokio::spawn(
            cluster.clone().serve(journal::journal::PROTOCOL),
        ));
        clusters.push(cluster);
    }
    clusters[0].initialize().await.unwrap();
    let leader = timeout(Duration::from_secs(15), async {
        loop {
            if let Some(c) = clusters
                .iter()
                .find(|c| c.raft.metrics().borrow().state == openraft::ServerState::Leader)
            {
                break c.clone();
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let follower = clusters.iter().find(|c| c.id != leader.id).unwrap();
    assert!(leader.response(old.peer_id()).await.is_err());
    let phone_node = Node::start(
        phone.clone(),
        NodeConfig::new(protocol::Namespace::jlucraft()),
    )
    .await
    .unwrap();
    phone_node
        .dial(follower.node.addresses()[0].clone())
        .await
        .unwrap();
    let response = client::trust::execute::<EmptyDomain>(
        &phone_node,
        follower.node.peer_id(),
        &leader.cluster,
        &phone,
        &*log.lock().await,
        Action::AnchorDigest {
            id: "unified".into(),
            digest: "b".repeat(64),
        },
        journal::journal::PROTOCOL,
    )
    .await
    .unwrap();
    assert!(response.error.is_none(), "{:?}", response.error);
    let before_failover = leader.store.state().await;
    let stopped_id = leader.id;
    leader.raft.shutdown().await.unwrap();
    let successor = timeout(Duration::from_secs(15), async {
        loop {
            if let Some(c) = clusters.iter().find(|c| {
                c.id != stopped_id
                    && c.raft.metrics().borrow().state == openraft::ServerState::Leader
            }) {
                break c.clone();
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    phone_node
        .dial(successor.node.addresses()[0].clone())
        .await
        .unwrap();
    let response = client::trust::execute::<EmptyDomain>(
        &phone_node,
        successor.node.peer_id(),
        &successor.cluster,
        &phone,
        &*log.lock().await,
        Action::AnchorDigest {
            id: "after-election".into(),
            digest: "c".repeat(64),
        },
        journal::journal::PROTOCOL,
    )
    .await
    .unwrap();
    assert!(response.error.is_none(), "{:?}", response.error);
    let expected = successor.store.state().await;
    let revoke = f.record(
        TrustAction::RevokePermission { id: "admin".into() },
        &[&f.roots[0]],
    );
    {
        let mut log = log.lock().await;
        log.append(revoke).unwrap();
        log.mark_current().unwrap();
    }
    assert!(successor.response(phone.peer_id()).await.is_err());
    assert!(follower.response(phone.peer_id()).await.is_err());
    timeout(Duration::from_secs(5), async {
        loop {
            if futures::future::join_all(
                clusters
                    .iter()
                    .filter(|c| c.id != stopped_id)
                    .map(|c| c.store.state()),
            )
            .await
            .iter()
            .all(|s| s == &expected)
            {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    for c in &clusters {
        if c.id != stopped_id {
            c.raft.shutdown().await.unwrap();
        }
    }
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    drop(successor);
    drop(leader);
    drop(clusters);
    for (i, node) in nodes.into_iter().enumerate() {
        let reopened = Store::open_with_namespace(
            &dir.path().join(format!("raft-{i}")),
            Cluster::genesis(genesis.clone(), &peers).unwrap(),
            protocol::Namespace::jlucraft(),
        )
        .unwrap();
        assert_eq!(
            reopened.state().await,
            if (i + 1) as u64 == stopped_id {
                before_failover.clone()
            } else {
                expected.clone()
            }
        );
        Arc::try_unwrap(node)
            .ok()
            .unwrap()
            .shutdown()
            .await
            .unwrap();
    }
    phone_node.shutdown().await.unwrap();
}

fn attribute_action(kind: &str, value: &str) -> TrustAction {
    TrustAction::BindAttribute {
        member: "person".into(),
        club: "club-0".into(),
        kind: kind.into(),
        value: value.into(),
    }
}

fn assert_attribute_denied(f: &Fixture, action: TrustAction, keys: &[&Identity]) {
    let mut state = f.state.clone();
    let before = serde_json::to_value(&state).unwrap();
    assert!(matches!(
        state.apply(&f.record(action, keys)),
        Err(Error::Denied)
    ));
    assert_eq!(serde_json::to_value(&state).unwrap(), before);
}

#[test]
fn attribute_binding_requires_member_and_attestor_signatures() {
    let mut f = Fixture::new();
    let person = Identity::generate();
    let stranger = Identity::generate();
    f.member("person", &person);
    let action = attribute_action("badge", "staff-A");
    for keys in [
        vec![],
        vec![&person],
        vec![&f.roots[0]],
        vec![&person, &stranger],
    ] {
        assert_attribute_denied(&f, action.clone(), &keys);
    }
    let record = f.record(action, &[&person, &f.roots[0]]);
    f.state.apply(&record).unwrap();
    assert_eq!(f.state.attribute("person", "badge"), Some("staff-A"));
}

#[test]
fn attribute_binding_requires_membership_in_attesting_club() {
    let f = Fixture::new();
    // A known identity and its own signature still need membership in this club.
    for member in ["founder-1", "unknown"] {
        assert_attribute_denied(
            &f,
            TrustAction::BindAttribute {
                member: member.into(),
                club: "club-0".into(),
                kind: "badge".into(),
                value: "staff-A".into(),
            },
            &[&f.roots[0], &f.roots[1]],
        );
    }
}

#[test]
fn attribute_values_are_unique_within_kind_across_clubs() {
    let mut f = Fixture::new();
    let person = Identity::generate();
    f.member("person", &person);
    let record = f.record(
        attribute_action("badge", "staff-A"),
        &[&person, &f.roots[0]],
    );
    f.state.apply(&record).unwrap();
    // Reasserting the same member's binding is allowed.
    let record = f.record(
        attribute_action("badge", "staff-A"),
        &[&person, &f.roots[0]],
    );
    f.state.apply(&record).unwrap();
    let action = |kind: &str| TrustAction::BindAttribute {
        member: "founder-1".into(),
        club: "club-1".into(),
        kind: kind.into(),
        value: "staff-A".into(),
    };
    assert_attribute_denied(&f, action("badge"), &[&f.roots[1]]);
    let record = f.record(action("contact"), &[&f.roots[1]]);
    f.state.apply(&record).unwrap();
    let record = f.record(
        attribute_action("badge", "staff-B"),
        &[&person, &f.roots[0]],
    );
    f.state.apply(&record).unwrap();
    let record = f.record(action("badge"), &[&f.roots[1]]);
    f.state.apply(&record).unwrap();
    assert_eq!(f.state.attribute("person", "badge"), Some("staff-B"));
    assert_eq!(f.state.attribute("founder-1", "badge"), Some("staff-A"));
}

#[test]
fn attribute_actions_reject_invalid_identifiers() {
    let mut f = Fixture::new();
    let person = Identity::generate();
    f.member("person", &person);
    let record = f.record(
        attribute_action("badge", "staff-A"),
        &[&person, &f.roots[0]],
    );
    f.state.apply(&record).unwrap();
    for action in [
        attribute_action("badge", "staff-B"),
        TrustAction::UnbindAttribute {
            member: "person".into(),
            kind: "badge".into(),
        },
    ] {
        let value = serde_json::to_value(action).unwrap();
        for field in ["member", "club", "kind", "value"] {
            if value.get(field).is_none() {
                continue;
            }
            for invalid in ["", " ", "bad\nkind", "bad\0kind", &"x".repeat(129)] {
                let mut invalid_action = value.clone();
                invalid_action[field] = invalid.into();
                assert_attribute_denied(
                    &f,
                    serde_json::from_value(invalid_action).unwrap(),
                    &[&person, &f.roots[0]],
                );
            }
        }
    }
}

#[test]
fn attribute_verifiers_require_matching_live_evidence_and_club() {
    let mut f = Fixture::new();
    let person = Identity::generate();
    let verifier = Identity::generate();
    f.member("person", &person);
    // Bind the verifier device so revocation can also be exercised.
    f.member("verifier", &verifier);
    for (id, club, evidence, chair) in [
        ("wrong-kind", "club-0", "contact", 0),
        ("wrong-club", "club-1", "badge", 1),
    ] {
        let record = f.record(
            TrustAction::AuthorizeVerifier {
                id: id.into(),
                club: club.into(),
                device: verifier.peer_id().to_string(),
                evidence: [evidence.into()].into(),
            },
            &[&f.roots[chair]],
        );
        f.state.apply(&record).unwrap();
    }
    let action = attribute_action("badge", "staff-A");
    assert_attribute_denied(&f, action.clone(), &[&person, &verifier]);
    let record = f.record(
        TrustAction::AuthorizeVerifier {
            id: "matching".into(),
            club: "club-0".into(),
            device: verifier.peer_id().to_string(),
            evidence: ["badge".into()].into(),
        },
        &[&f.roots[0]],
    );
    f.state.apply(&record).unwrap();
    let record = f.record(action.clone(), &[&person, &verifier]);
    f.state.apply(&record).unwrap();
    assert_attribute_denied(&f, action.clone(), &[&verifier]);
    let mut revoked = f.state.clone();
    let record = f.record(
        TrustAction::RevokeVerifier {
            id: "matching".into(),
        },
        &[&f.roots[0]],
    );
    revoked.apply(&record).unwrap();
    assert!(matches!(
        revoked.apply(&{
            let mut record = revoked.draft(action.clone());
            for key in [&person, &verifier] {
                trust::sign_with_namespace(&mut record, key, &Namespace::jlucraft()).unwrap();
            }
            record
        }),
        Err(Error::Denied)
    ));
    let record = f.record(
        TrustAction::RevokeDevice {
            member: "verifier".into(),
            device: verifier.peer_id().to_string(),
        },
        &[&verifier],
    );
    f.state.apply(&record).unwrap();
    assert_attribute_denied(&f, action, &[&person, &verifier]);
}

#[test]
fn attribute_unbinding_requires_owner_or_recovery_quorum_and_releases_value() {
    let mut f = Fixture::new();
    let person = Identity::generate();
    f.member("person", &person);
    let bind = attribute_action("badge", "staff-A");
    let record = f.record(bind.clone(), &[&person, &f.roots[0]]);
    f.state.apply(&record).unwrap();
    let unbind = TrustAction::UnbindAttribute {
        member: "person".into(),
        kind: "badge".into(),
    };
    for keys in [vec![], vec![&f.roots[0]], vec![&f.roots[2]]] {
        assert_attribute_denied(&f, unbind.clone(), &keys);
    }
    for keys in [vec![&person], vec![&f.roots[0], &f.roots[1]]] {
        let record = f.record(unbind.clone(), &keys);
        f.state.apply(&record).unwrap();
        assert_eq!(f.state.attribute("person", "badge"), None);
        assert!(f.state.attributes("person").is_empty());
        assert_attribute_denied(&f, unbind.clone(), &[&person]);
        let record = f.record(bind.clone(), &[&person, &f.roots[0]]);
        f.state.apply(&record).unwrap();
    }
    let record = f.record(unbind, &[&person]);
    f.state.apply(&record).unwrap();
    let record = f.record(
        TrustAction::BindAttribute {
            member: "founder-1".into(),
            club: "club-1".into(),
            kind: "badge".into(),
            value: "staff-A".into(),
        },
        &[&f.roots[1]],
    );
    f.state.apply(&record).unwrap();
    assert_eq!(f.state.attribute("founder-1", "badge"), Some("staff-A"));
}

#[tokio::test]
async fn attribute_sessions_deny_missing_bindings_and_close_after_unbinding() {
    use futures::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(30), async {
        let f = Fixture::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("attributes.jsonl");
        let pin = f.state.checkpoint().genesis.clone();
        let mut log =
            TrustLog::open_with_namespace(&path, &f.genesis, &pin, Namespace::jlucraft()).unwrap();
        log.mark_current().unwrap();
        let view = log.view(Duration::from_secs(60)).unwrap();
        let mut server = node::Node::start(
            Identity::generate(),
            node::NodeConfig {
                listen: vec!["/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap()],
                session_policy: Some(node::attribute_session("badge")),
                ..node::NodeConfig::new(Namespace::jlucraft())
            },
        )
        .await
        .unwrap();
        let mut incoming = server.take_incoming().unwrap();
        let service = node::ServiceId::new();
        server
            .publish(node::Service {
                id: service,
                name: "attributes".into(),
                protocol: "/test/attributes/1".into(),
                metadata: vec![],
                access: node::AccessPolicy::Trust {
                    view: view.clone(),
                    requirement: TrustRequirement {
                        clubs: ["club-0".into()].into(),
                        permission: None,
                    },
                },
            })
            .await
            .unwrap();
        let client = node::Node::start(
            f.roots[0].clone(),
            node::NodeConfig::new(Namespace::jlucraft()),
        )
        .await
        .unwrap();
        client.dial(server.addresses()[0].clone()).await.unwrap();
        assert!(matches!(
            client.open_service(server.peer_id(), service).await,
            Err(Error::Denied)
        ));
        let append = |log: &mut TrustLog, action| {
            let mut record = log.state().draft(action);
            trust::sign_with_namespace(&mut record, &f.roots[0], &Namespace::jlucraft()).unwrap();
            log.append(record).unwrap();
        };
        // A different kind cannot satisfy the selected policy.
        append(
            &mut log,
            TrustAction::BindAttribute {
                member: "founder-0".into(),
                club: "club-0".into(),
                kind: "contact".into(),
                value: "office".into(),
            },
        );
        assert!(matches!(
            client.open_service(server.peer_id(), service).await,
            Err(Error::Denied)
        ));
        append(
            &mut log,
            TrustAction::BindAttribute {
                member: "founder-0".into(),
                club: "club-0".into(),
                kind: "badge".into(),
                value: "staff-A".into(),
            },
        );
        let mut stream = client
            .open_service(server.peer_id(), service)
            .await
            .unwrap();
        let mut accepted = incoming.recv().await.unwrap();
        let claims: TrustAdmission =
            serde_json::from_slice(accepted.claims.as_ref().unwrap()).unwrap();
        assert_eq!(claims.member, "founder-0");
        assert_eq!(
            claims.attributes,
            [
                ("badge".into(), "staff-A".into()),
                ("contact".into(), "office".into())
            ]
            .into()
        );
        stream.write_all(b"A").await.unwrap();
        stream.flush().await.unwrap();
        let mut byte = [0];
        accepted.stream.read_exact(&mut byte).await.unwrap();
        assert_eq!(byte, *b"A");
        append(
            &mut log,
            TrustAction::UnbindAttribute {
                member: "founder-0".into(),
                kind: "badge".into(),
            },
        );
        assert!(accepted.stream.read(&mut byte).await.is_err());
        assert!(matches!(
            client.open_service(server.peer_id(), service).await,
            Err(Error::Denied)
        ));
        assert_eq!(
            log.state().attribute("founder-0", "contact"),
            Some("office")
        );
        let checkpoint = log.state().checkpoint().clone();
        drop(log);
        let replay =
            TrustLog::open_with_namespace(&path, &f.genesis, &pin, Namespace::jlucraft()).unwrap();
        assert_eq!(replay.state().checkpoint(), &checkpoint);
        assert_eq!(replay.state().attribute("founder-0", "badge"), None);
        assert_eq!(
            replay.state().attribute("founder-0", "contact"),
            Some("office")
        );
        drop(accepted);
        drop(stream);
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
