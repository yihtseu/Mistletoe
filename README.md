# Mistletoe

Mistletoe is a permissioned federation for research verification and agent
execution over the Model Context Protocol (MCP). Researchers register artifacts
and their dependencies, claim authorship, and collect signed verification
receipts. Agents sign requests locally. Nodes enforce permissions and budgets
before calling external tools.

Use Rust 1.89 or later on Unix. Run `cargo install --locked --path crates/agentic`
from the workspace root. Use `mistletoe --help` and `mistletoe <command> --help`
for command options.

## Node service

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
Keep credentials out of task arguments and receipts, which replicate to members.

### Governance and recovery

Use `draft --config FILE --action TRUST_ACTION.json --output RECORD.json` to draft
and sign a live identity action. Other signers use
`cosign --key KEY --manifest NETWORK.json --input RECORD.json --output SIGNED.json`.
Publish the completed record with `mistletoe call --config BRIDGE.json
--tool identity_append --arguments SIGNED.json`. Publish to each voter, or request `identity_sync` with
`{"peer":"CURRENT_VOTER_PEER_ID"}` on the other voters. Each voter verifies the
signed history. A stale voter rejects business requests. Coordinate identity
updates before submitting new application actions. Membership and device
revocations propagate through this same signed history.

Compare a stale host's `identity_status` history with current voters before
using the host key to call `identity_confirm` with the reviewed checkpoint.
Keep this administrative key out of ordinary agent bridges.

Use `Tick` to advance business expiry. For an interrupted task, inspect
`agent_state` and reconcile the operation ID with the upstream. Upstreams
should authenticate the executor and store results by `Idempotency-Key`.
Requesting execution again can publish a saved receipt during its lease.
After expiry, use the saved receipt with `Resolve`. If the outcome is uncertain,
the grant owner should check for external effects before authorizing another
attempt, recording a result, or canceling.

## Research verification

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
{"type":"set_research_verifier","verifier":"VERIFIER_MEMBER_ID","enabled":true}
```

Select independent verifiers and review their evidence and toolchain choices.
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

## MCP gateway

Use [the MCP verifier](crates/mcp/src/lib.rs) with a shared replay cache per
acceptance boundary. Bind each principal to permitted services and destinations.
Preserve omitted arguments when signing. Use `mcp::request_commitment` to
construct the signed request and `Verified::signed_arguments` before dispatch.
Enable `forwarding` for relay operations. Keep relay keys separate from agent keys.

## Development

See [CI](.github/workflows/ci.yml) for workspace checks. With the SP1 toolchain
installed, run `scripts/check-zkvm.sh` to compile the protocol and state for a guest.
