//! Cross-library acceptance for the agentic chain: signed identity facts, replicated
//! governance, and MCP envelope authentication as assembled by the agentic node.
use authority::journal::Journal;
use federation::{Config, Federation, Storage};
use identity::{Identity, mcp_envelope as envelope};
use multibase::Base;
use protocol::{
    McpAudience, McpClaims, TrustAction, TrustBusinessBinding,
    agentic::{self, CapabilityId, Grant, Receipt, Tool, ToolId},
};
use serde_json::json;
use state::{agentic::Agentic, governance::Action as Governance};
use std::collections::{BTreeMap, BTreeSet};
use tests::support;

const NOW: u64 = 1_700_000_000_000;

fn run(
    ids: &support::Identities,
    journal: &mut Journal<Agentic>,
    key: &Identity,
    now: u64,
    action: agentic::Action,
) -> authority::Result<()> {
    ids.run(journal, key, now, Governance::Domain(action))
}

fn echo_tool(worker: &Identity, requires_approval: bool) -> Tool {
    Tool {
        id: ToolId("echo".into()),
        service: "upstream".into(),
        name: "echo".into(),
        description: "Echo a scoped input".into(),
        input_schema: json!({"type":"object"}),
        executors: BTreeSet::from([worker.peer_id().to_string()]),
        allowed_owners: BTreeSet::from(["owner".into()]),
        units: 1,
        requires_approval,
        enabled: true,
    }
}

fn delegation(agent_peer: &str, tool: &ToolId, max_calls: u64) -> Grant {
    Grant {
        id: CapabilityId("delegation".into()),
        agent: agent_peer.into(),
        tools: BTreeSet::from([tool.clone()]),
        fixed_arguments: BTreeMap::from([("scope".into(), json!("owned"))]),
        max_calls,
        max_units: max_calls,
        ttl_ms: 600_000,
    }
}

#[test]
fn signed_governance_drives_the_delegated_task_lifecycle_across_a_journal_reopen() {
    let owner = Identity::generate();
    let agent = Identity::generate();
    let worker = Identity::generate();
    let outsider = Identity::generate();
    let mut ids = support::Identities::new(
        &[
            (&owner, "owner", "club"),
            (&agent, "agent", "club"),
            (&worker, "worker", "club"),
        ],
        "owner",
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agentic-journal");
    let mut journal = Journal::<Agentic>::open_with_namespace(
        &path,
        ids.genesis(),
        protocol::Namespace::builtin(),
    )
    .unwrap();
    let tool = ToolId("echo".into());
    let capability = CapabilityId("delegation".into());
    let agent_peer = agent.peer_id().to_string();
    // Only identity admins register tools; the domain rejects a plain writer.
    run(
        &ids,
        &mut journal,
        &owner,
        NOW + 1000,
        agentic::Action::RegisterTool {
            tool: echo_tool(&worker, true),
        },
    )
    .unwrap();
    assert!(
        run(
            &ids,
            &mut journal,
            &agent,
            NOW + 2000,
            agentic::Action::RegisterTool {
                tool: echo_tool(&worker, false),
            }
        )
        .is_err()
    );
    run(
        &ids,
        &mut journal,
        &owner,
        NOW + 3000,
        agentic::Action::Grant {
            grant: delegation(&agent_peer, &tool, 2),
        },
    )
    .unwrap();
    // Devices outside the roster fail the signed-command permission check.
    assert!(
        run(
            &ids,
            &mut journal,
            &outsider,
            NOW + 4000,
            agentic::Action::Submit {
                key: "outsider".into(),
                capability: capability.clone(),
                tool: tool.clone(),
                arguments_json: r#"{"scope":"owned"}"#.into(),
                ttl_ms: 60_000,
            }
        )
        .is_err()
    );
    let submit = |key: &str| agentic::Action::Submit {
        key: key.into(),
        capability: capability.clone(),
        tool: tool.clone(),
        arguments_json: r#"{"scope":"owned","value":1}"#.into(),
        ttl_ms: 30_000,
    };
    run(&ids, &mut journal, &agent, NOW + 5000, submit("first")).unwrap();
    let first = agentic::task_id(&agent_peer, "first");
    // Approval-gated tools cannot be leased before the owner approves.
    assert!(
        run(
            &ids,
            &mut journal,
            &worker,
            NOW + 6000,
            agentic::Action::Claim {
                task: first.clone(),
                lease_ms: 10_000,
            }
        )
        .is_err()
    );
    run(
        &ids,
        &mut journal,
        &owner,
        NOW + 7000,
        agentic::Action::Approve {
            task: first.clone(),
        },
    )
    .unwrap();
    run(
        &ids,
        &mut journal,
        &worker,
        NOW + 8000,
        agentic::Action::Claim {
            task: first.clone(),
            lease_ms: 10_000,
        },
    )
    .unwrap();
    run(
        &ids,
        &mut journal,
        &worker,
        NOW + 9000,
        agentic::Action::Start {
            task: first.clone(),
            attempt: 1,
        },
    )
    .unwrap();
    run(
        &ids,
        &mut journal,
        &worker,
        NOW + 10_000,
        agentic::Action::Complete {
            task: first.clone(),
            attempt: 1,
            receipt: Receipt {
                output_json: r#"{"value":1}"#.into(),
                is_error: false,
            },
        },
    )
    .unwrap();
    assert!(matches!(
        journal.state().domain.tasks[&first].state,
        agentic::TaskState::Succeeded { .. }
    ));
    assert_eq!(
        journal.state().domain.capabilities[&capability].used_calls,
        1
    );
    // An approved but unexpired leased queue entry expires on Tick and frees its reservation.
    run(&ids, &mut journal, &agent, NOW + 11_000, submit("second")).unwrap();
    let second = agentic::task_id(&agent_peer, "second");
    run(
        &ids,
        &mut journal,
        &owner,
        NOW + 12_000,
        agentic::Action::Approve {
            task: second.clone(),
        },
    )
    .unwrap();
    run(
        &ids,
        &mut journal,
        &owner,
        NOW + 42_000,
        agentic::Action::Tick,
    )
    .unwrap();
    assert!(!journal.state().domain.tasks.contains_key(&second));
    assert_eq!(
        journal.state().domain.archived_tasks[&second].outcome,
        state::agentic::Outcome::Expired
    );
    assert_eq!(
        journal.state().domain.capabilities[&capability].reserved_calls,
        0
    );
    // A revoked identity permission immediately blocks further signed commands.
    let root = ids.root("club");
    ids.append(
        TrustAction::RevokePermission {
            id: "permission-agent".into(),
        },
        &[&root],
    );
    assert!(run(&ids, &mut journal, &agent, NOW + 43_000, submit("third")).is_err());
    // The signed history rebuilds the identical business state from disk.
    let before = journal.state().clone();
    drop(journal);
    let reopened = Journal::<Agentic>::open_with_namespace(
        &path,
        ids.genesis(),
        protocol::Namespace::builtin(),
    )
    .unwrap();
    assert_eq!(reopened.state(), &before);
}

#[tokio::test]
async fn local_federation_governs_agentic_tasks_through_the_assembled_authority() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let host = Identity::generate();
        let agent = Identity::generate();
        let worker = Identity::generate();
        let outsider = Identity::generate();
        let mut ids = support::Identities::new(
            &[
                (&host, "owner", "club"),
                (&agent, "agent", "club"),
                (&worker, "worker", "club"),
            ],
            "owner",
        );
        // The assembled service is bound like the agentic node's manifest binding.
        ids.service(&host, "agentic", "owner", "admin");
        let root = ids.root("club");
        for (member, id) in [("agent", "agentic-agent"), ("worker", "agentic-worker")] {
            ids.append(
                TrustAction::GrantPermission {
                    id: id.into(),
                    member: member.into(),
                    service: "agentic".into(),
                    permission: "write".into(),
                },
                &[&root],
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let trust_path = dir.path().join("identity.jsonl");
        let (genesis, pin) = ids.copy_log(&trust_path);
        let mut config = Config::<Agentic>::new(
            host.clone(),
            genesis,
            Storage {
                trust: trust_path,
                journal: dir.path().join("chain.json"),
            },
        )
        .unwrap();
        config.binding = TrustBusinessBinding {
            genesis: pin,
            namespace: "governance".into(),
            audience: host.peer_id().to_string(),
            service: "agentic".into(),
            club: "club".into(),
        };
        config.network.listen = vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()];
        config.network.hole_punching = false;
        let federation = Federation::start(config).await.unwrap();
        let authority = federation.authority();
        let tool = ToolId("echo".into());
        let capability = CapabilityId("delegation".into());
        let agent_peer = agent.peer_id().to_string();
        authority
            .apply(
                &host,
                Governance::Domain(agentic::Action::RegisterTool {
                    tool: echo_tool(&worker, false),
                }),
            )
            .await
            .unwrap();
        authority
            .apply(
                &host,
                Governance::Domain(agentic::Action::Grant {
                    grant: Grant {
                        fixed_arguments: BTreeMap::new(),
                        max_calls: 1,
                        max_units: 1,
                        ..delegation(&agent_peer, &tool, 1)
                    },
                }),
            )
            .await
            .unwrap();
        let submit = || {
            Governance::Domain(agentic::Action::Submit {
                key: "first".into(),
                capability: capability.clone(),
                tool: tool.clone(),
                arguments_json: r#"{"value":1}"#.into(),
                ttl_ms: 300_000,
            })
        };
        assert!(authority.apply(&outsider, submit()).await.is_err());
        authority.apply(&agent, submit()).await.unwrap();
        let task = agentic::task_id(&agent_peer, "first");
        authority
            .apply(
                &worker,
                Governance::Domain(agentic::Action::Claim {
                    task: task.clone(),
                    lease_ms: 60_000,
                }),
            )
            .await
            .unwrap();
        authority
            .apply(
                &worker,
                Governance::Domain(agentic::Action::Start {
                    task: task.clone(),
                    attempt: 1,
                }),
            )
            .await
            .unwrap();
        authority
            .apply(
                &worker,
                Governance::Domain(agentic::Action::Complete {
                    task: task.clone(),
                    attempt: 1,
                    receipt: Receipt {
                        output_json: r#"{"value":1}"#.into(),
                        is_error: false,
                    },
                }),
            )
            .await
            .unwrap();
        let state = authority.state(host.peer_id()).await.unwrap();
        assert_eq!(state.revision, 6);
        assert!(matches!(
            state.domain.tasks[&task].state,
            agentic::TaskState::Succeeded { .. }
        ));
        assert_eq!(state.domain.capabilities[&capability].used_calls, 1);
        assert!(authority.state(outsider.peer_id()).await.is_err());
        federation.shutdown().await;
        federation.join().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn verified_envelopes_bind_devices_to_roster_members_and_permissions() {
    let owner = Identity::generate();
    let agent = Identity::generate();
    let outsider = Identity::generate();
    let mut ids = support::Identities::new(
        &[(&owner, "owner", "club"), (&agent, "agent", "club")],
        "owner",
    );
    ids.service(&owner, "agentic", "owner", "admin");
    let root = ids.root("club");
    ids.append(
        TrustAction::GrantPermission {
            id: "agentic-agent".into(),
            member: "agent".into(),
            service: "agentic".into(),
            permission: "write".into(),
        },
        &[&root],
    );
    let trust = ids.log.state().clone();
    // The service audience is the node's own peer, as in the node's manifest.
    let node = owner.peer_id().to_string();
    let namespace = protocol::Namespace::builtin();
    let request = json!({
        "jsonrpc":"2.0","id":"1","method":"tools/call",
        "params":{"name":"task_submit","arguments":{"key":"first"}}
    });
    let commitment = mcp::request_commitment(&request).unwrap();
    let sign = |key: &Identity, service: &str, nonce: &str| {
        let claims = McpClaims {
            signer: key.peer_id().to_string(),
            public_key: Base::Base64Pad.encode(key.public_key().to_bytes()),
            aud: McpAudience {
                gateway: node.clone(),
                peer: node.clone(),
                service: service.into(),
                tool: "task_submit".into(),
            },
            iat_ms: NOW,
            exp_ms: NOW + envelope::MAX_LIFETIME_MS,
            nonce: nonce.into(),
            digest: envelope::request_digest(&commitment).unwrap(),
        };
        envelope::sign_with_namespace(claims, key, &namespace).unwrap()
    };
    let cache = envelope::ReplayCache::default();
    let expected = envelope::Expected {
        gateway: &node,
        peer: &node,
        service: "agentic",
        tool: "task_submit",
        allowed_drift_ms: 0,
        request: &commitment,
        replay_cache: &cache,
    };
    // A confirmed device verifies, then maps to its member and that member's permissions.
    let signed = sign(&agent, "agentic", "nonce-1");
    envelope::verify_with_namespace(&signed, NOW, &expected, &namespace).unwrap();
    assert_eq!(
        trust.member_for_device(&signed.claims.signer),
        Some("agent")
    );
    assert!(trust.permits(&signed.claims.signer, &node, "agentic", "write"));
    assert!(!trust.permits(&signed.claims.signer, &node, "agentic", "admin"));
    // Replaying the same envelope is rejected by the shared cache.
    assert!(envelope::verify_with_namespace(&signed, NOW, &expected, &namespace).is_err());
    // An admin device carries the admin permission through the same chain.
    let admin = sign(&owner, "agentic", "nonce-2");
    envelope::verify_with_namespace(&admin, NOW, &expected, &namespace).unwrap();
    assert!(trust.permits(&admin.claims.signer, &node, "agentic", "admin"));
    // A valid envelope from an unknown device has no roster member to authorize.
    let unknown = sign(&outsider, "agentic", "nonce-3");
    envelope::verify_with_namespace(&unknown, NOW, &expected, &namespace).unwrap();
    assert!(trust.member_for_device(&unknown.claims.signer).is_none());
    // An envelope for another service audience is rejected before any roster lookup.
    let wrong = sign(&agent, "other-service", "nonce-4");
    assert!(envelope::verify_with_namespace(&wrong, NOW, &expected, &namespace).is_err());
}
