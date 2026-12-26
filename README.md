# Mistletoe

Mistletoe is a permissioned federation for research verification and agent
execution over the Model Context Protocol (MCP). Researchers register artifacts
and their dependencies, claim authorship, and collect signed verification
receipts. Agents sign requests locally. Nodes enforce permissions and budgets
before calling external tools.

Use Rust 1.100 or later on Unix. Run `cargo install --locked --path crates/agentic`
from the workspace root. Use `mistletoe --help` and `mistletoe <command> --help`
for command options.

## Node service

For a running federation, follow the guides to [invite members and devices](docs/join.md),
[add an organization as a club](docs/organizations.md), [change voters online](docs/live-voters.md),
[adapt resource use](docs/resources.md), [dispatch a queued task](docs/scheduling.md)
or [contribute compute without voting](docs/scheduling.md#contribute-compute-from-a-non-voting-device).

### Operate a running federation

| Goal | Entry point |
| --- | --- |
| Run up to 16 concurrent calls on an outbound device | [Continuous worker](docs/scheduling.md#keep-a-worker-online) |
| Discover voters from one pinned endpoint and balance load | [Discovery](docs/discovery.md) and [worker directory](docs/worker-directory.md) |
| Keep identity leases current | [Optional quorum renewal](docs/identity-renewal.md) |
| Inspect completed work and verification outcomes | [Signed contribution reports](docs/contributions.md) |
| Pay a reserved fee for a verified task in internal units | [Automatic settlement](docs/settlement.md) |
| Repair missing or corrupt evidence and drain stores | [Evidence replication](docs/evidence-replication.md) |
| Exchange evidence digests across independent domains | [Bilateral gateway example](docs/evidence-exchange.md) |
| Execute an approved task across two federations | [Delegation](docs/delegation.md) |
| Distribute independent budgets among Raft groups | [Live partitions](docs/live-partitions.md) |

### Check a deployment

Start with a pinned bridge and inspect the signed capacity report. For an
approved inline task, confirm the intended executors are eligible before
dispatch. If using internal credits, [reserve the fee](docs/settlement.md)
for the expected payee before execution. Restrict the tool to that executor
when a specific payee is required.

```sh
mistletoe discover --config bridge.json
mistletoe dispatch --config bridge.json --task "$TASK_ID"
mistletoe contributions --config bridge.json
mistletoe settle --config settle.json --once
```

Run the last command only on the meter host with its private journal.
Repeat it to check that a settled session produces no further charge.
If a dispatch times out, inspect the task and recover its receipt before
attempting another execution.

To exercise the workflow with temporary keys, a local HTTP tool and three
voters, run the following from the checkout. The second test exercises
partition routing through the CLI. Both require loopback sockets.

```sh
cargo test --locked -p mistletoe-agentic --test operational_flow --test partition_cli
```

### Establish a network

Keep secrets and node data outside the checkout. Create the private directory
first. Generate each key on its owner's device. The examples use placeholder
paths and peer IDs.

```sh
mistletoe keygen --output /absolute/private/founder.key
mistletoe keygen --output /absolute/private/agent.key
```

Create a JSON array of voter multiaddresses. To reach one voter over both a LAN
and a VPN, use its device peer ID on both addresses.

```json
[
  "/ip4/192.168.1.10/tcp/4101/p2p/FOUNDER_PEER_ID",
  "/ip4/100.80.12.34/tcp/4101/p2p/FOUNDER_PEER_ID"
]
```

Create the signed network manifest, then enroll each additional voter and agent
as a separate member before starting the network.

```sh
mistletoe genesis --key /absolute/private/founder.key \
  --organization agents --group operators \
  --voters /absolute/private/voters.json --output /absolute/private/network.json
mistletoe enroll --manifest /absolute/private/network.json \
  --owner-key /absolute/private/founder.key --member-key /absolute/private/agent.key
```

Enrollment requires both signatures. Run it in a trusted signing environment
before starting the network. Distribute only the public manifest to voters and
bridges. Verify its genesis pin with the founders through an independent channel.
Use signed identity records for membership changes after startup.

### Run nodes

Use the same manifest on each voter. Replace `manifest` below with its JSON
contents. Give each voter its own key, data directory, and upstream credentials.
For the founding voter, use the key that signed the manifest.

```json
{
  "manifest": {},
  "key_file": "/absolute/private/node.key",
  "data_dir": "/absolute/private/node-data",
  "listen": "127.0.0.1:4201",
  "p2p_listen": ["/ip4/0.0.0.0/tcp/4101"],
  "p2p": {
    "advertised_networks": ["192.168.1.0/24", "100.64.0.0/10"],
    "preferred_networks": ["192.168.1.0/24", "100.64.0.0/10"],
    "excluded_networks": ["172.17.0.0/16"],
    "dial_concurrency": 3
  },
  "upstreams": {
    "office": {
      "url": "https://tools.example.com/mcp",
      "tools": {"create_ticket": {}},
      "bearer_file": "/absolute/private/office.token"
    },
    "verification": {
      "url": "https://verification.example.com/mcp",
      "tools": {
        "verify": {"timeout_ms": 1800000, "lease_ms": 1920000}
      },
      "bearer_file": "/absolute/private/verification.token"
    }
  }
}
```

Adapt the network ranges to the host. Bind specific addresses in `p2p_listen`
to restrict incoming connections. Use `external_addresses` for forwarded
endpoints. Advertising an address does not restrict incoming traffic.

Set bearer files to mode 0600. Choose a lease long enough for the upstream
timeout and consensus delays. Keep voter identity views fresh through receipt
publication. See [node configuration](crates/agentic/src/config.rs) and
[routing policy](crates/node/src/routing.rs) for defaults and limits.

```sh
mistletoe serve --config /absolute/private/node.json --initialize
```

Choose one initial voter to run with `--initialize` once. Omit the flag on
other voters and on every restart. Place voters in independent failure domains
so a majority can keep working during outages. Only admit voters you trust to
follow the protocol. Put a TLS reverse proxy in front of the loopback `/mcp`
listener for remote agents.

### Connect an agent

Use the agent's own key and the selected voter's peer ID. Replace `manifest`
with the same public manifest used by the voter.

```json
{
  "manifest": {},
  "key_file": "/absolute/private/agent.key",
  "endpoint": "https://node.example.com/mcp",
  "node_peer": "NODE_PEER_ID"
}
```

Configure the agent to start the signing bridge over stdio.

```sh
mistletoe bridge --config /absolute/private/bridge.json
```

Discover tools and input schemas with MCP `tools/list`. An administrator
registers tools and executors. Owners grant agents limited calls, units, and
lifetimes. Use `agent_apply` to submit a task, `agent_execute` to request
execution after approval, and `agent_state` to inspect the committed result.
Keep credentials out of arguments and receipts. A registered executor can
store [large arguments](docs/task-arguments.md) locally. Their digest and
fixed arguments replicate with the task. Receipts still replicate. If an
upload fails after commit, repeat the identical submission on the intended
executor or cancel the pending task to release its budget.

### Governance and recovery

Use `draft --config FILE --action TRUST_ACTION.json --output RECORD.json` to draft
and sign a live identity action. Other signers use
`cosign --key KEY --manifest NETWORK.json --input RECORD.json --output SIGNED.json`.
Publish the completed record with `mistletoe call --config BRIDGE.json
--tool identity_append --arguments SIGNED.json`. Serialize updates on one
current voter. Running nodes poll one voter per second in rotation and verify newer signed records locally, including
revocations. For manual repair, request `identity_sync` with
`{"peer":"CURRENT_VOTER_PEER_ID"}`. Wait for convergence before submitting
dependent actions. By default, equal histories do not renew the identity
lease (five minutes). Multi-voter deployments can enable
[quorum renewal](docs/identity-renewal.md). A stale voter rejects business requests.

Compare a stale host's `identity_status` history with current voters before
using the host key to call `identity_confirm` with the reviewed checkpoint.
Keep this administrative key out of ordinary agent bridges.

Use `identity_member` on the bridge with `{"device":"PEER_ID"}` to look up
a single device at the last verified head. The bridge checks the voter's
signature and a fresh challenge. Refresh with `agent_state` after a head
change. This lookup provides discovery only.

Use `Tick` to advance business expiry and archive terminal records. Use
`agent_page` with `{"collection":"archived_tasks","limit":50}`. Pass
`next_after` as `after` together with the returned `revision`. Restart on
revision conflict. Other collections are `tasks`, `capabilities` and
`archived_capabilities`. Pages report the node's view. Use the full snapshot
for independent verification.

For an interrupted task, inspect
`agent_state` and reconcile the operation ID with the upstream. Upstreams
should authenticate the executor and store results by `Idempotency-Key`.
Requesting execution again can publish a saved receipt during its lease.
After expiry, use the saved receipt with `Resolve`. If the outcome is uncertain,
the grant owner should check for external effects before authorizing another
attempt, recording a result, or canceling.

## Research verification

Store artifact or evidence directories outside consensus. Keep the source
stable during import. Share the digest and transfer the directory separately.
Fetch into a new directory outside the store. Registration hashes the local
bundle with the same Merkle encoding. A store is local to its operator.

```sh
digest=$(mistletoe store --store /private/objects --bundle DIR)
mistletoe fetch --store /private/objects --digest "$digest" --output CHECKED_DIR
```

Register dependencies first. Keep a separate private nonce file per artifact
outside the bundle. Claiming authorship publishes the nonce.

```sh
mistletoe artifact --config BRIDGE.json --bundle DIR --id ARTIFACT_ID \
    --kind proof_module --nonce-file /private/ARTIFACT_ID.nonce
mistletoe claim --config BRIDGE.json --artifact ARTIFACT_ID \
    --nonce-file /private/ARTIFACT_ID.nonce
```

Pass `--dependency ID` for each prerequisite. To submit on another author's
behalf, use `--author-commitment HEX` with the commitment they prepared via
`protocol::research::attribution::commitment`.

A governance admin enables each research verifier by submitting this action
through `agent_apply` or `mistletoe apply`.

```json
{
  "type": "set_research_verifier",
  "profile": {
    "verifier_id": "VERIFIER_MEMBER_ID",
    "organization": "ORG",
    "check": "formal_proof",
    "toolchain_name": "lean",
    "toolchain_version": "4.9.0",
    "environment_digest": "REPLACE_WITH_64_LOWERCASE_HEX_DIGITS"
  },
  "enabled": true
}
```

The profile is pinned by governance. Set `check` to `"formal_proof"`,
`"reproduction"` or `{"model_review":{"family":"FAMILY"}}`. The signed
subject binds the task, result, specification and soundness policy. Select
independent verifiers and review their evidence and toolchain choices.
Use `cargo run -p mistletoe-agentic --example verify -- plan.json` with a
trusted [plan](crates/agentic/examples/verify.rs). Run the [reference MCP
service](docs/reference.md) with [two local models](docs/live-models.md)
to compare reproduction with independent reviews. For offline checks,
`agentic::verification::verify_export` checks a v2 receipt bundle against
the job, full state and independently trusted state hash. Store raw evidence
with `agentic::content::put_evidence` and pass `|id| content::evidence(store, id)`
to the verifier. These digests cover the bytes alone.
Run verification outside consensus. Distinguish formal proof checks from
empirical reproduction when interpreting receipts. Review conflicts before
an administrator seals a decision with a signed `resolve` and adjudication note.

Call `research_export_receipt_bundle` with `{"artifact":"ARTIFACT_ID"}` to
inspect signed receipts alongside the snapshot proof. See the
[research transitions](crates/state/src/research.rs) for aggregation rules
and the [indexer](crates/indexer/src/lib.rs) for querying snapshots.

## Using the federation library

The following doctest starts two nodes, synchronizes signed membership and
permissions, and submits a governance command.

```rust
use federation::prelude::*;
use protocol::TrustAction;
use state::governance::Action;

# #[tokio::main]
# async fn main() -> Result<()> {
let founder = Identity::generate();
let operator = Identity::generate();
let namespace = Namespace::new("acme", 1)?;
let (genesis, pin) = GenesisBuilder::new(namespace, 1)
    .founder(founder.peer_id(), "office", founder.public_key())
    .build()?;
let directory = tempfile::tempdir()?;
let storage = |name: &str| Storage {
    trust: directory.path().join(format!("{name}.trust.jsonl")),
    journal: directory.path().join(format!("{name}.journal.json")),
};
let mut first: Config = Config::new(founder.clone(), genesis.clone(), storage("first"))?;
first.network.listen = vec!["/ip4/127.0.0.1/tcp/0".parse().map_err(protocol::Error::protocol)?];
let first = Federation::start(first).await?;
let second: Config = Config::new(operator.clone(), genesis, storage("second"))?;
let second = Federation::start(second).await?;
second.node().dial(first.node().addresses()[0].clone()).await?;

let mut identity = first.trust_view().state()?.as_ref().clone();
assert_eq!(identity.checkpoint().genesis, pin);
let actions = [
    TrustAction::ConfirmMember {
        member: operator.peer_id().to_string(), club: "office".into(),
        device: Some(operator.peer_id().to_string()), evidence: "manual".into(), verifier: None,
    },
    TrustAction::RegisterService {
        service: "governance".into(), audience: founder.peer_id().to_string(), club: "office".into(),
    },
    TrustAction::GrantPermission {
        id: "operator-admin".into(), member: operator.peer_id().to_string(),
        service: "governance".into(), permission: "admin".into(),
    },
];
for action in actions {
    let mut draft = RecordBuilder::new(&identity, action);
    draft.sign(&founder)?;
    if matches!(draft.record().action, TrustAction::ConfirmMember { .. }) {
        draft.sign(&operator)?;
    }
    let record = draft.finish()?;
    first.append_identity(record.clone()).await?;
    identity.apply(&record)?;
}
second.synchronize(first.node().peer_id()).await?;
first.authority().apply(&operator, Action::<EmptyDomain>::AnchorDigest {
    id: "report".into(), digest: "a".repeat(64),
}).await?;
assert_eq!(first.authority().state(operator.peer_id()).await?.revision, 1);
first.shutdown().await;
second.shutdown().await;
first.join().await?;
second.join().await?;
# Ok(())
# }
```

For production, persist device keys and use separate trust and journal paths.
Identity synchronization alone leaves governance journals independent. For
replicated governance, configure the same voters, service audience, genesis,
and initial domain state on each replica. See the
[federation integration tests](crates/federation/tests/assembly.rs).

### Optional library components

* [Workers](crates/federation/src/workers.rs) discover eligible executors and
  export scoped tasks. Keep owner credentials local. Check the current lease
  and commit Start before any effect. The logical operation ID survives
  reassignment. The upstream idempotency key identifies one attempt.
* [Routing](crates/federation/src/routing.rs) uses explicitly pinned gateways
  and a single authenticated hop between independent domains. Pins expire
  within five minutes. The receiver must commit deliveries idempotently to
  survive a restart of its in-memory replay cache.
* [Credits](crates/state/src/credits.rs) runs as a separate journal domain.
  The payer reserves credits before offline work. The designated meter signs
  usage batches. Clearing trusts a pinned exporter up to a cumulative cap.
  For online tasks the [settlement service](docs/settlement.md) verifies
  the executor's completion through a pinned voter and charges the agreed
  fee against a pre-funded session.

Back up the entire data directory while stopped. Consensus checkpoints,
WAL files, audit segments, identity logs and their checkpoints belong
together. Large identity histories are referenced by signed checkpoints.
Restore each voter's identity log before opening the consensus store.
See [capacity and recovery](docs/local-capacity.md#capacity-after-separating-identity-history). The new storage
format and receipt schema require fresh state or a separately verified
migration from older deployments.

## MCP gateway

Use [the MCP verifier](crates/mcp/src/lib.rs) with a shared replay cache per
acceptance boundary. Bind each principal to permitted services and destinations.
Preserve omitted arguments when signing. Use `mcp::request_commitment` to
construct the signed request and `Verified::signed_arguments` before dispatch.
Enable `forwarding` for relay operations. Keep relay keys separate from agent keys.

## Development

See [CI](.github/workflows/ci.yml) for workspace checks. The optional
[sum guest](docs/zkvm.md) executes and verifies Miden proofs locally.
The separate `scripts/check-zkvm.sh` checks SP1 compilation of protocol
and state when the Succinct toolchain is installed.

### Local capacity checks

See [local measurements](docs/local-capacity.md), [enrollment and
recovery](docs/enrollment.md) and [M1–M5 simulations](docs/scale.md).
The [Linux experiment guide](docs/long-runs.md) covers retained logs,
long runs and recovery checks.

```sh
cargo test --locked -p mistletoe-state --test capacity -- --nocapture
cargo test --locked -p mistletoe-journal --test identity_capacity -- --ignored --exact identity_capacity --nocapture
```

The first test measures in-memory transitions, archive commitments and
replay after expiry. The second uses two segmented identity logs. For the
100k experiment allow at least 12 GiB of free disk. Add
`MISTLETOE_ENROLLMENT_LIMIT=10000` before the command to stop at 10k.
Use `--release` for enrollment timing. Check the reported first rejection,
since reaching a capacity limit also ends the experiment successfully.

On an idle Linux machine run the following tests separately.

```sh
cargo test --locked -p mistletoe-agentic --test load submissions -- --ignored --nocapture
cargo test --locked -p mistletoe-agentic --test load soak -- --ignored --nocapture
cargo test --locked -p mistletoe-tests --features consensus --test consensus
```

The first runs one signing client with 3, 5 and 7 local voters. Set
`MIST_TASKS` for the number of submissions per payload size (default 100).
RSS covers the process and disk growth includes all voters before the forced
snapshot. Network totals count JSON payload bytes sent by all voters
and MCP HTTP request and response bodies in the test process. They exclude
transport overhead. Recovery measures restart
through a successful read and comparison of every local state.

The soak alternates two executors against a local MCP service for 24 hours.
After the initial burst, the test pauses four minutes between tasks to keep
the signed history within the snapshot transfer budget.
It takes a voter offline through log compaction, rejoins and restarts it,
and checks committed state, effect count and usage. Set `MIST_SOAK_SECONDS=0`
to stop after the compaction and recovery checks. A short run does not
establish 24-hour availability.
