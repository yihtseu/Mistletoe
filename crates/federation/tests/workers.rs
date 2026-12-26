use federation::{
    prelude::*,
    workers::{PortableTask, WorkerDirectory, binding_operation_id},
};
use protocol::{Error, TrustAction, TrustBusinessBinding, agentic::*, digest};
use state::{State, agentic::Agentic, governance::Action as Governance};

#[test]
fn reassignment_preserves_scope_and_never_replays_running_effects() -> Result<()> {
    let owner = Identity::generate();
    let agent = Identity::generate();
    let first = Identity::generate();
    let second = Identity::generate();
    let reader = Identity::generate();
    let peer = |key: &Identity| key.peer_id().to_string();
    let ns = Namespace::new("workers", 1)?;
    let (genesis, pin) = GenesisBuilder::new(ns.clone(), 1)
        .founder(owner.peer_id(), "lab", owner.public_key())
        .build()?;
    let mut trust = TrustState::new_with_namespace(&genesis, &pin, ns)?;
    for worker in [&agent, &first, &second, &reader] {
        let mut record = RecordBuilder::confirm_member(
            &trust,
            peer(worker),
            "lab",
            Some(worker.peer_id()),
            "manual",
        );
        record.sign(&owner)?.sign(worker)?;
        trust.apply(&record.finish()?)?;
    }
    let mut service = RecordBuilder::new(
        &trust,
        TrustAction::RegisterService {
            service: "agentic".into(),
            audience: peer(&owner),
            club: "lab".into(),
        },
    );
    service.sign(&owner)?;
    trust.apply(&service.finish()?)?;
    for (key, role) in [
        (&owner, "admin"),
        (&agent, "write"),
        (&first, "write"),
        (&second, "write"),
        (&reader, "read"),
    ] {
        let mut record =
            RecordBuilder::grant_permission(&trust, peer(key), peer(key), "agentic", role);
        record.sign(&owner)?;
        trust.apply(&record.finish()?)?;
    }
    let mut state = State::<Agentic>::new(TrustBusinessBinding {
        genesis: pin,
        namespace: "governance".into(),
        audience: peer(&owner),
        service: "agentic".into(),
        club: "lab".into(),
    })?;
    let commit = |state: &mut State<Agentic>, actor: &Identity, now, action| {
        state.apply(
            &peer(actor),
            state.revision,
            now,
            Governance::Domain(action),
            &trust,
        )
    };
    let tool = ToolId("document".into());
    let capability = CapabilityId("single-write".into());
    commit(
        &mut state,
        &owner,
        1,
        Action::RegisterTool {
            tool: Tool {
                id: tool.clone(),
                service: "docs".into(),
                name: "write".into(),
                description: String::new(),
                input_schema: serde_json::json!({"type":"object"}),
                executors: [&first, &second, &reader].into_iter().map(peer).collect(),
                allowed_owners: [peer(&owner)].into(),
                units: 5,
                requires_approval: false,
                enabled: true,
            },
        },
    )?;
    commit(
        &mut state,
        &owner,
        2,
        Action::Grant {
            grant: Grant {
                id: capability.clone(),
                agent: peer(&agent),
                tools: [tool.clone()].into(),
                fixed_arguments: [("path".into(), serde_json::json!("report"))].into(),
                max_calls: 1,
                max_units: 5,
                ttl_ms: 200,
            },
        },
    )?;
    let submit = |path: &str| Action::Submit {
        key: "save".into(),
        capability: capability.clone(),
        tool: tool.clone(),
        arguments_json: serde_json::json!({"path":path}).to_string(),
        ttl_ms: 100,
    };
    assert!(commit(&mut state, &agent, 3, submit("other")).is_err());
    commit(&mut state, &agent, 3, submit("report"))?;
    let task = task_id(&peer(&agent), "save");
    let target = digest(b"remote");
    let directory = WorkerDirectory::new(&state, &trust, 4, |s| s)?;
    let candidates = directory.discover(&task)?;
    assert_eq!(candidates.len(), 2);
    assert!(candidates.contains(&first.peer_id()) && candidates.contains(&second.peer_id()));
    assert!(directory.export(&task, &target).is_err());
    let claim = Action::Claim {
        task: task.clone(),
        lease_ms: 10,
    };
    commit(&mut state, &first, 4, claim.clone())?;
    let directory = WorkerDirectory::new(&state, &trust, 4, |s| s)?;
    let original = directory.export(&task, &target)?;
    let wire = serde_json::to_string(&original).map_err(Error::protocol)?;
    assert!(!wire.contains(&peer(&owner)) && !wire.contains(&peer(&agent)));
    let decoded: PortableTask = serde_json::from_str(&wire).map_err(Error::protocol)?;
    assert_eq!(original, decoded);
    assert!(
        directory
            .start(&decoded, &target, second.peer_id())
            .is_err()
    );
    assert!(
        directory
            .start(&decoded, &digest(b"other"), first.peer_id())
            .is_err()
    );
    let mut tampered = decoded.clone();
    tampered.arguments_json = "{}".into();
    assert!(
        directory
            .start(&tampered, &target, first.peer_id())
            .is_err()
    );
    let old_start = directory.start(&decoded, &target, first.peer_id())?;
    let mut revoked = state.clone();
    commit(
        &mut revoked,
        &owner,
        5,
        Action::Revoke {
            capability: capability.clone(),
        },
    )?;
    assert!(
        WorkerDirectory::new(&revoked, &trust, 5, |s| s)?
            .start(&decoded, &target, first.peer_id())
            .is_err()
    );
    assert!(commit(&mut revoked, &first, 6, old_start.clone()).is_err());
    assert!(decoded.validate(14).is_err());
    commit(&mut state, &second, 14, Action::Tick)?;
    commit(&mut state, &second, 15, claim.clone())?;
    assert!(commit(&mut state, &first, 16, old_start).is_err());
    let directory = WorkerDirectory::new(&state, &trust, 16, |s| s)?;
    let next = directory.export(&task, &target)?;
    assert_eq!(next.operation, original.operation);
    assert_eq!(
        next.operation,
        binding_operation_id(&state.identity, &task)?
    );
    assert_eq!(next.lease.attempt, 2);
    let start = directory.start(&next, &target, second.peer_id())?;
    commit(&mut state, &second, 16, start.clone())?;
    assert!(commit(&mut state, &second, 17, start).is_err());
    commit(&mut state, &first, 25, Action::Tick)?;
    assert!(matches!(
        state.domain.tasks[&task].state,
        TaskState::Uncertain { .. }
    ));
    assert!(
        WorkerDirectory::new(&state, &trust, 25, |s| s)?
            .discover(&task)
            .is_err()
    );
    assert!(commit(&mut state, &first, 26, claim).is_err());
    let budget = &state.domain.capabilities[&capability];
    assert_eq!(
        (
            budget.used_calls,
            budget.used_units,
            budget.reserved_calls,
            budget.reserved_units
        ),
        (1, 5, 0, 0)
    );
    Ok(())
}
