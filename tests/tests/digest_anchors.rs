use authority::journal::{Command, Journal, SignedCommand, TrustedCommand};
use identity::Identity;
use state::{EmptyDomain, governance::Action};
use tests::support;
#[test]
fn journal_locks_replays_and_rejects_tampering_and_unauthorized_anchors() {
    let admin = Identity::generate();
    let user = Identity::generate();
    let ids = support::Identities::new(
        &[(&admin, "admin", "club"), (&user, "user", "club")],
        "admin",
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("business");
    let genesis = ids.genesis::<EmptyDomain>();
    let mut journal =
        Journal::open_with_namespace(&path, genesis.clone(), protocol::Namespace::builtin())
            .unwrap();
    assert!(
        Journal::open_with_namespace(&path, genesis.clone(), protocol::Namespace::builtin())
            .is_err()
    );
    let action = Action::AnchorDigest {
        id: "report".into(),
        digest: "a".repeat(64),
    };
    assert!(ids.run(&mut journal, &user, 1, action.clone()).is_err());
    let command = SignedCommand::sign_with_namespace(
        &admin,
        TrustedCommand {
            genesis: journal.genesis_hash().into(),
            previous: journal.head().unwrap(),
            identity: ids.log.state().checkpoint().clone(),
            command: Command {
                revision: 0,
                expires_ms: 100,
                action: action.clone(),
            },
        },
        &protocol::Namespace::builtin(),
    )
    .unwrap();
    let history = ids.log.history_since(None).unwrap();
    journal
        .execute(command.clone(), history.clone(), ids.log.state(), 1)
        .unwrap();
    assert!(matches!(
        journal.execute(command, history, ids.log.state(), 2),
        Err(authority::Error::Conflict)
    ));
    assert!(ids.run(&mut journal, &admin, 2, action).is_err());
    let expected = journal.state().clone();
    drop(journal);
    let reopened =
        Journal::open_with_namespace(&path, genesis.clone(), protocol::Namespace::builtin())
            .unwrap();
    assert_eq!(reopened.state(), &expected);
    drop(reopened);
    let mut bytes: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    bytes[0]["state_hash"] = "0".repeat(64).into();
    std::fs::write(&path, serde_json::to_vec(&bytes).unwrap()).unwrap();
    assert!(Journal::open_with_namespace(path, genesis, protocol::Namespace::builtin()).is_err());
}
#[test]
fn business_schema_contains_only_service_actions_and_requires_identity_binding() {
    for kind in [
        "enroll",
        "grant_admin",
        "revoke_admin",
        "adopt_identity",
        "install_council",
        "rotate_member_device",
    ] {
        assert!(
            serde_json::from_value::<Action<EmptyDomain>>(serde_json::json!({"type":kind}))
                .is_err()
        );
    }
    for kind in ["map_legacy", "approve_migration"] {
        assert!(
            serde_json::from_value::<protocol::TrustAction>(serde_json::json!({"type":kind}))
                .is_err()
        );
    }
    assert!(
        serde_json::from_value::<state::State<EmptyDomain>>(
            serde_json::json!({"revision":0,"admins":[],"members":{},"clock_ms":0})
        )
        .is_err()
    );
}

#[test]
fn journal_replays_archived_segments_and_requires_their_complete_chain() {
    let admin = Identity::generate();
    let mut ids = support::Identities::new(&[(&admin, "admin", "club")], "admin");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("business");
    let genesis = ids.genesis::<EmptyDomain>();
    let open =
        || Journal::open_with_namespace(&path, genesis.clone(), protocol::Namespace::builtin());
    let mut journal = open().unwrap();
    let first = ids.log.state().checkpoint().clone();
    for i in 1..=33 {
        if i == 33 {
            ids.service(&admin, "other", "admin", "write");
        }
        ids.run(
            &mut journal,
            &admin,
            i,
            Action::AnchorDigest {
                id: format!("report-{i}"),
                digest: "a".repeat(64),
            },
        )
        .unwrap();
    }
    let state = journal.state().clone();
    let head = journal.head().unwrap();
    let archive = dir.path().join("business.0.audit");
    assert!(archive.metadata().unwrap().len() > path.metadata().unwrap().len());
    let tail: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        tail[0]["identity"],
        serde_json::to_value(ids.log.history_since(Some(&first)).unwrap()).unwrap()
    );
    drop(journal);
    let mut reopened = open().unwrap();
    assert_eq!(
        reopened.identity_checkpoint(),
        Some(ids.log.state().checkpoint())
    );
    assert_eq!(reopened.state(), &state);
    assert_eq!(reopened.head().unwrap(), head);
    ids.run(
        &mut reopened,
        &admin,
        34,
        Action::AnchorDigest {
            id: "after-restart".into(),
            digest: "b".repeat(64),
        },
    )
    .unwrap();
    drop(reopened);
    std::fs::rename(archive, dir.path().join("missing")).unwrap();
    assert!(open().is_err());
}
