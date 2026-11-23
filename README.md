# Federated Core

An independent permissioned agentic MCP system with shared identity, protocol, governance, consensus, and execution libraries.

## Setup and structure

The node executable and libraries live together in `crates/`. `crates/agentic` assembles the shared federation, identity, state, journal, and MCP libraries directly. The protocol schema is defined in `crates/protocol/src/lib.rs`; deterministic agentic rules live in `crates/state`. Cross-library integration tests live in `tests/`, and the live node workflow lives in `crates/agentic/tests/`. This checkout supplies the complete system.

## Packages and versions

Every package inherits the root workspace version, Rust edition, license, and repository metadata. Dependency coordinates and versions are declared once in `[workspace.dependencies]`; members inherit them and select their required features. One root `Cargo.lock` covers the complete system.

| Package | Target |
| --- | --- |
| `protocol` | `protocol` |
| `identity` | `identity` |
| `state` | `state` |
| `journal` | `journal` |
| `node` | `node` |
| `authority` | `authority` |
| `client` | `client` |
| `events` | `events` |
| `flows` | `flows` |
| `gateway` | `llm_gateway` |
| `terminal` | `terminal_runtime` |
| `federation` | `federation` |
| `verifier` | `verifier` |
| `sandbox` | `sandbox` |
| `crosscheck` | `crosscheck` |
| `indexer` | `indexer` |
| `agentic` | `agentic` library and `agentic` executable |

Existing Rust library import names remain in use throughout the workspace. The executable shares the same release and uses the root GPL-3.0-only license.

## Protocol namespaces

`protocol::Namespace` contains `organization`, `wire_version`, and
`signing_version`. Organizations contain 1–64 lowercase ASCII letters, digits,
or hyphens. Both versions must be positive. `Namespace::builtin()` in code
selects the compile-time default organization namespace; `Namespace` has no `Default` implementation.
Wire versions select transport protocols and KAD keys. Signing versions select
all three signature domains and default to 1 independently of the wire version.
The protocol constants use the `federated-core` protocol family under the
configured organization.

`TrustGenesis.namespace` is the federation identity and is included in its
canonical JSON digest. There is no separate genesis federation string. Identity
state derives its namespace from the pinned genesis; a supplied
namespace must match its organization and signing version. Its runtime wire
version may change while the original genesis and pin remain immutable. The
legacy signed record field `federation` is derived from `namespace.organization`
and checked during replay. Changing any genesis
namespace field changes its pin; existing genesis pins must be reviewed again
when migrating from the old structure.

Construct nodes with `NodeConfig::new(namespace)`. Client trust configuration
and document fetch inputs require an explicit namespace object. Configuration
accepts `version` as an input alias for `wire_version`, so existing explicit
`{"organization":"jlucraft","version":1}` values retain their meaning.
Serialization always emits the split version fields. Exported trust configuration
always includes its namespace. Terminal node arguments require `--organization`
and `--protocol-version`.
Use `open_with_namespace`, `sign_with_namespace`, and `verify_with_namespace` for
identity logs, governance journals, and offline signatures. Implicit namespace
variants have been removed. Upgrading only the wire version preserves signature
domains and signed payload bytes; it does not rewrite a pinned genesis.

The build variable `FEDERATED_CORE_ORGANIZATION` selects the compiled default
organization, which is `jlucraft` when unset.
This setting applies to `Namespace::builtin()` and the exported protocol constants.
All consumer repositories must build with the same value. These sentinel constants
are rewritten by `resolve_protocol` at the node boundary to the configured namespace.

## MCP envelopes

`protocol` defines `McpAudience`, `McpClaims`, and `McpEnvelope`. The opt-in
`identity::mcp_envelope` module signs and verifies these claims. `Expected` supplies the audience, request, clock drift,
and a shared `ReplayCache`; verification inserts the nonce only after every check
passes. Keep one cache per acceptance boundary; its default capacity is 65,536.
Clock drift must not exceed the fixed 30-second replay retention after expiry.

Headers use unpadded base64url with a 4 KiB encoded limit.
`verify_signature_with_namespace` lets HTTP hosts reject invalid signatures
before reading a body. Hosts still check admission, time, audience, request
commitment, and replay through the complete verifier before dispatch.
Public keys use protobuf Ed25519 keys in standard padded base64; signatures use the same base64
alphabet. `identity::mcp_envelope::canonical_request(method, arguments)` is the
shared commitment constructor. It recursively sorts keys and returns
`{"method": method, "params": {"arguments": arguments}}`, omitting `arguments`
when absent. For MCP tool calls, use the tool name as `method` and preserve the
presence of the original `params.arguments`; other RPC methods use their params
as arguments. Callers remove only `params._meta` before construction; nested
`_meta` keys remain signed. Hash the constructor's output with `request_digest`,
which rejects floating-point parameters and batches. Missing arguments and an
explicit empty object have different digests.
HTTP integration is left to consumers. `OpsRequest.delegation` optionally holds
an envelope, tool name, and optional arguments. An absent arguments field is
omitted during serialization and remains absent for digest verification; only
tool mapping substitutes `{}`. `client::ops::tool_request` is the shared
strict mapping from MCP operations tools to `OpsOp`; requests without delegation
retain their existing JSON shape. Operations audit records can carry optional
`relay` and `nonce` fields.

Governance `journal::journal::Exchange` optionally holds an `McpEnvelope` in
`delegation`; `Request`, commands, journal entries, and signed history keep their
existing encoding. Both authority implementations first check the genesis pin,
require the transport peer's service-scoped `mcp_relay` permission, and verify
the envelope against the local peer, journal protocol, transport peer, and tool.
After digest verification and nonce insertion, the envelope signer becomes the
actor and must match the command signer. Snapshot reads use that actor; delegated
genesis discovery is denied. Each authority acceptance boundary owns a replay cache.

`journal::mcp::tool_request` and `request_tool` share the strict mapping between
`application_snapshot` with `{}` and `Request::Snapshot`, and between
`application_submit` with `{"command":{"payload":"...","public_key":"...","signature":"..."}}`
and `Request::Execute`. All three command fields use canonical standard padded
base64. Identity history is supplied separately and is not part of the tool digest.
Relay permission, signature, time, audience, and actor failures map to `Denied`;
format and digest failures map to `Protocol`; nonce reuse and a changed journal
head map to `Conflict`; a full replay cache maps to `Capacity`. A head conflict
requires signing a new command against the current head and a new envelope nonce.

`client::journal::request_delegated` sends a journal request through a caller-owned
relay node with an optional envelope, verifies the pinned authority response, and
clears any unverified identity projection. `client::trust::history_since`, also
available through `client::journal`, replays paginated identity records against the
business identity genesis pin and returns history after the journal anchor plus
the current checkpoint. It rejects forks, rollback, oversized pages, and stalled
pagination. Application commands and identity records are drafted and signed by
the agent locally; the gateway needs only its relay private key.

## Validation

Select one validation channel for a batch and reuse successful results for unchanged inputs. Standard commands:

```sh
python3 scripts/check-layers.py
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Read [AGENTS.md](AGENTS.md) before making changes.

## Using the federation library

`federation::prelude` reexports `Namespace`, `TrustGenesis`, `Identity`,
`NodeConfig`, `AccessPolicy`, `TrustState`, `Domain`, `EmptyDomain`, and the
assembly and builder types. No game crate is required. Implement `Domain` for
application transitions; the default is `EmptyDomain`. `state::Domain` defines
only `State`, `Action`, and `transition`. Domains opt into workflow execution
with an explicit `impl flows::Workflow for MyDomain`; there is no blanket
implementation. `Flows<D>` implements `Domain` and `Workflow` when `D: Workflow`,
and `flows::ai_job` requires the same bound. Data types such as `FlowsState<D>`
retain their `Domain` bound. `EmptyDomain` remains usable for governance without
implementing `Workflow`.

`flows::Workflow: Domain` owns point balance, debit and credit hooks, workflow
payer authorization, AI allowance debit and refund hooks, AI document actions,
artifact and review material lookup, workflow input and worker selection, AI
review requirements, approval clubs, and transitions with an artifact. Defaults
return `Denied` for point, allowance, payer, AI document, review material, and
workflow input operations; artifact lookup returns `NotFound`, worker selection
returns `None`, AI review is not required, and approval clubs are empty.
`transition_with_artifact` delegates to `Domain::transition` and ignores the
artifact. Hooks run deterministically without I/O; their migration does not
change serialized state, actions, or protocol definitions.

`identity::trust::GenesisBuilder` accepts an explicit namespace, founder peers,
clubs, public keys, and a strict majority quorum. `build` returns the validated
`TrustGenesis` and its pin. `RecordBuilder` accepts a locally replayed `TrustState`;
`build` returns an unsigned record with that state's next sequence and previous
head. Its named constructors cover device binding and revocation, permission
grants, membership revocation, and manual member confirmation. `new` accepts any
existing `TrustAction`. `sign` signs locally; `collect_signature` verifies and
collects a `TrustSignature` produced on another device over the exact draft.
`finish` verifies the complete record against replay rules without changing the
input state. Missing device signatures and insufficient recovery quorum return
errors. `require_quorum` additionally requires the current distinct chair quorum
for any action. Other actions retain their existing authorization rules.
Builders read no storage, environment, or global state.

Identity attributes use `TrustAction::BindAttribute { member, club, kind, value }`
and `UnbindAttribute { member, kind }`, serialized as `bind_attribute` and
`unbind_attribute`. Consumers define kinds and any domain-specific value format.
Core validates identifiers and enforces global value uniqueness within each kind.
Binding requires current membership in the specified club, the member's signature,
and either that club's chair or an active verifier whose evidence includes the
exact kind. Unbinding requires an existing binding and the member's signature or
the current chair recovery quorum, as with device revocation. Unbinding releases
the value for reuse. `TrustState::attribute(member, kind)` reads one value;
`attributes(member)` returns all current values. Management forms expose kind and
value as generic text and expose verifier evidence as an `identifiers` list with
no built-in choices.
These actions replace the previous domain-specific binding schema; existing
signed histories need a consumer-owned migration before replay with this version.

The following example runs as a `federation` doctest directly from this
README. It creates two identities, constructs a pinned root, starts two nodes,
registers a service and grants permission through signed identity records,
synchronizes the second node, and submits a governance command.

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
let mut second: Config = Config::new(operator.clone(), genesis, storage("second"))?;
second.network.bootstrap = first.node().addresses();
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

Use persistent device keys and independently distribute and review the genesis
pin in production. `Storage` requires distinct trust and journal file paths with
existing parent directories. `Config::new` enables identity, governance, and
event services, pins governance to the identity genesis and local audience, and
uses the first founder's club. Assembly grants no permissions automatically.

### Consensus assembly

`Config.consensus` defaults to `None`: each instance is a single writer with an
independent local governance journal. Identity synchronization does not replicate
that journal. Set `Some(ConsensusConfig { members })` for replicated governance.
Members are 1, 3, 5, or 7 distinct peers, each specified as a complete multiaddress
ending in `/p2p/<peer>`. Every replica supplies the same members, governance
binding, initial domain state, and identity genesis. Member IDs are assigned by
sorted peer strings so input order does not change the cluster pin. For example,
set every replica's `config.binding.audience` to the chosen service peer before
starting; register that audience and grant permissions through identity history.

Assembly uses `authority::consensus::Cluster::start`, adds remote members as
bootstrap addresses, serves consensus governance and events, and exposes the
replica through `cluster()`. Call `cluster().initialize().await` once
on the chosen initial node of a new cluster; never initialize on restart.
`authority()` provides the same read and command interface for both modes.
`journal()` returns `Some` only in single-writer mode. Replication uses the
existing consensus persistence format. Shutdown drains Raft before stopping the
transport.

### Authorization freshness and lifecycle

`Config.max_staleness` defaults to 300 seconds and must be finite and positive.
Starting confirms the locally replayed identity head for one lease.
Reads and writes require a current view; expiry returns
`Error::AuthorityUnavailable`. Identity reads and appends do not renew that lease.
Call `refresh().await` only when the host can confirm that its locally
verified identity head is current, or use `synchronize(peer).await` to fetch and
verify a peer's complete signed identity history. Refresh is available in both
modes so expired replicas can recover without restarting. Synchronization failure immediately marks the view stale; shutdown
also invalidates it. No background task renews authorization freshness.
Host administration can read `local_identity_history` while stale and use
`confirm_identity` to confirm a reviewed checkpoint. A changed head rejects the
confirmation. Hosts must restrict these operations to their own administrator.

`config.namespace` and `config.session_policy` override their network equivalents.
The session policy is an optional `Arc<dyn Fn(&TrustState, &str) -> Option<String>
+ Send + Sync>` and can capture application configuration. Its default is `None`.
`NodeConfig::new(namespace)` also defaults to `session_policy: None`. Hosts must
select any attribute policy; the library does not require attributes by default.
Set `session_policy: Some(attribute_session("badge"))` on `NodeConfig`, or on the
assembly `Config` when using `Federation`, to require that kind for trusted business
sessions. Missing bindings deny admission; changing or unbinding the selected
attribute closes existing sessions. Other kinds do not affect that policy.
The public `attribute_session(kind)` factory is available from both `node` and
`federation`. Admission claims carry the member's `attributes` map.
Live trust, membership, device revocation, and freshness checks still apply
without an extension policy.
`config.access` defaults to `AccessPolicy::Deny` for `publish_service` business
hooks; raw authority protocols apply their own checks. `Services` controls
identity, governance, and event serving. Consensus serving is required when
consensus is configured. `shutdown().await` signals cancellation and returns
unit; `join().await` drains tasks, stops Raft and the node, and returns task errors.

## MCP envelope gateway

The MCP verifier uses the 2026-07-28 protocol. Discovery uses `server/discover`;
each request supplies the protocol version, client information, and client
capabilities in `params._meta`. The previous initialization handshake is removed.

## Agentic execution

`protocol::agentic` defines the tool, capability, task, and receipt schema.
`action_schema()` generates the agent action JSON Schema from these Rust types.
`state::agentic::Agentic` implements their deterministic transitions. An
administrator registers tools, permitted owners, and executor keys. Owners grant
agents bounded calls, units, lifetime, and fixed argument fields. Tasks reserve
budget before approval, pin the registered tool generation, and acquire a fenced
execution lease. Starting spends the reservation; completion records a receipt.
Revocation and membership changes are checked before execution. `Tick` advances
expiry using the journal's committed time. An expired running lease becomes
uncertain; its owner must record a result, cancel, or authorize another attempt.

`Authority::execute_signed` accepts a locally signed command, checks the caller
key, and supplies verified identity history from the node. `response` and
`identity_history` support local signing without sending an agent key to a node.
The federation integration test runs three voters through agent submission,
approval, competing executors, receipts, leader replacement, and restart.
The `agentic` workspace member supplies the executable service and local
signing bridge described below.

The node carries two deliberately separate network surfaces. Federation-internal
traffic — discovery, admission, consensus, and replicated governance — runs on
the shared libp2p transport from `federation-node`. The MCP protocol surface is
HTTP: the node serves signed tool requests over a loopback listener and calls
operator-configured MCP upstreams as a client. MCP message framing lives in
`protocol`, signed-envelope verification and response parsing live in
`mcp`, and the executable keeps only the HTTP and stdio transport
glue.

## Node service

Build the complete workspace from its root:

```sh
cargo build --workspace --locked
```

The executable is `target/debug/agentic`. To install the command used in the
examples below, run `cargo install --locked --path crates/agentic`.
Agent reasoning and agent private keys stay in the local environment; nodes own
their executor keys and call operator-configured MCP upstreams.

### Establish a network

Keep keys, configuration, and node data outside the checkout, for example under
`~/.local/share/agentic`. Create the parent directory first. Key files are
created with mode 0600 and never overwritten. Node data directories use mode
0700. The CLI prints public identity information after key creation.

```sh
agentic keygen --output /absolute/private/founder.key
agentic keygen --output /absolute/private/agent.key
```

Create a JSON array of voter multiaddresses, with each address ending in its
node's peer ID. Use 1, 3, 5, or 7 distinct voters. For example:

```json
["/ip4/127.0.0.1/tcp/4101/p2p/FOUNDER_PEER_ID"]
```

Create the signed network manifest, then enroll each additional voter and agent
as a separate member before starting the network:

```sh
agentic genesis --key /absolute/private/founder.key \
  --organization agents --group operators \
  --voters /absolute/private/voters.json --output /absolute/private/network.json
agentic enroll --manifest /absolute/private/network.json \
  --owner-key /absolute/private/founder.key --member-key /absolute/private/agent.key
```

The founding ceremony signs membership with both the chair key and the new member
key. The manifest contains public keys and signed records. Distribute it to all
voters and bridges and review the genesis pin through an independent channel.
Distribute each private key only to its owner. `enroll` edits the initial manifest
for a network that has not started. Live governance uses signed identity records.
The CLI creates one founding chair; the existing signed governance actions can add
chairs and change the recovery quorum.

### Run nodes

Each node configuration has these fields:

```json
{
  "manifest": {},
  "key_file": "/absolute/private/node.key",
  "data_dir": "/absolute/private/node-data",
  "listen": "127.0.0.1:4201",
  "p2p_listen": ["/ip4/0.0.0.0/tcp/4101"],
  "upstreams": {
    "office": {
      "url": "https://tools.example.com/mcp",
      "tools": ["create_ticket"],
      "bearer_file": "/absolute/private/office.token"
    }
  }
}
```

Replace the empty `manifest` object with the complete network manifest. All nodes
use the same manifest, service audience, and voter set. Each node uses its own key,
data directory, listeners, and upstream credentials. `bearer_file` may be `null`;
when present it must have mode 0600. The configured service and tool list constrain
every on-chain tool registration at the execution boundary.

```sh
agentic serve --config /absolute/private/node.json --initialize
```

Use `--initialize` once, on the chosen initial voter of a new network. Start other
voters and restart existing voters without it. Raft requires a majority to commit.
Its crash-fault model assumes admitted voters follow the protocol. Changes to
voter membership after creation are not exposed by this executable.

HTTP listens only on loopback. Put a TLS reverse proxy in front of `/mcp` for
remote agents. Remote endpoints require HTTPS; numeric loopback addresses may use
HTTP. Upstream MCP tool responses may use JSON or request-scoped SSE. Redirects are rejected.
Browser Origin requests are rejected. Every node request requires a signed,
time-bound, audience-bound envelope and a unique nonce. The HTTP protocol version,
method, and tool headers must match the JSON-RPC request.
Replay storage is isolated by member, including all of that member's devices.
`replay_member_capacity` defaults to 256 live nonces per member. A node retains
up to 256 active member caches; idle caches expire after all retained nonces.
Quota exhaustion returns HTTP 429 without evicting live entries.

### Connect an agent

A local bridge configuration contains the network manifest, the agent's own key,
the selected node URL, and that node's peer ID:

```json
{
  "manifest": {},
  "key_file": "/absolute/private/agent.key",
  "endpoint": "https://node.example.com/mcp",
  "node_peer": "NODE_PEER_ID"
}
```

Configure the agent's stdio MCP server command as:

```sh
agentic bridge --config /absolute/private/bridge.json
```

The bridge exposes `agent_state`, `agent_apply`, and `agent_execute`.
`agent_apply` accepts the action JSON Schema generated from `protocol::agentic`.
It reads the current chain and signed identity history, signs the action locally,
and submits it. A concurrent head change requires fetching state and submitting
again. Task submission keys deduplicate repeated submissions by the same signer.
Use `agent_state` to observe the committed result.

The owner first registers a tool with its executor keys and permitted owner member
IDs, then grants an agent a set of tools, lifetime, call budget, unit budget, and
fixed argument fields. Agents submit tasks using these grants. A tool can require
owner approval. `agent_execute` takes `{"task":"TASK_ID"}` and asks the selected
node to execute it. The node must be a permitted executor. An execution
request waits for the execution outcome and returns the task state. Local
configuration and executor errors are returned before a claim. The owned execution
job continues if the caller disconnects; subsequent state reads show its result.

For manual administration, `apply --config FILE --action ACTION.json` uses the same
local signing path. `call --config FILE --tool NAME --arguments INPUT.json` invokes
a node tool. The node-facing application tools are `application_snapshot`,
`application_submit`, and `task_execute`.

### Governance and recovery

Use `draft --config FILE --action TRUST_ACTION.json --output RECORD.json` to draft
and sign a live identity action. Other signers use
`cosign --key KEY --manifest NETWORK.json --input RECORD.json --output SIGNED.json`.
Publish the completed record with `call --tool identity_append` and the record as
the arguments file. Publish to each voter, or request `identity_sync` with
`{"peer":"CURRENT_VOTER_PEER_ID"}` on the other voters. Each voter verifies the
signed history; a stale voter rejects business requests. Coordinate identity
updates before submitting new application actions. Membership and device
revocations propagate through this same signed history.

Identity freshness defaults to five minutes after startup, synchronization, or host
confirmation; `identity_lease_ms` configures that interval. There is no automatic
business expiry timer. Use `identity_sync`
against a current voter. For an expired host, its own node key can call
`identity_status`, review its `history` against the other voters, then call
`identity_confirm` with the returned `checkpoint`
`{"genesis":"PIN","sequence":0,"head":"HEAD"}`. A concurrent head change
rejects confirmation. This is an operator assertion of currentness; the host key
is an administration credential. Use it only in a protected local operator bridge.

The executor commits a claim and a start before making an external call. It saves
an execution intent and the received result durably in the private outbox. The
remaining lease must cover the external timeout and a commit margin before
dispatch. It can republish a saved receipt while its lease remains active by
requesting execution again. After expiry, that request returns `saved_receipt` for
the owner to record through `Resolve`. A request interrupted
without a receipt becomes uncertain and is never automatically dispatched again.
After restart, `agent_execute` reconciles the named task. `Tick` advances expiry
and changes an expired running lease to uncertain. The grant owner resolves an
uncertain task by recording a result, canceling it, or granting another attempt.
Each new attempt spends another call and unit reservation. Revocation blocks
starting new work; an external operation already started may still complete.

Arguments and receipts are replicated to permissioned members. Put external
credentials in node configuration, and use task fields only for data intended for
the ledger. The core bounds tools, grants, tasks, and individual JSON payloads;
this implementation retains task history and has no archival operation.


## Research verification

The research layer registers artifacts in a dependency DAG, aggregates
verification receipts from independent verifiers, and flags conflicts as
`uncertain` for explicit governance resolution. Schema lives in
`protocol::research`; deterministic transitions live in `state::research`.

Register a bundle with deterministic Merkle digests and a local signature:

```sh
agentic artifact --config BRIDGE.json --bundle DIR --id ARTIFACT_ID \
    --kind proof_module [--dependency ID]... [--author-commitment HEX]
```

The digest covers sorted relative paths and file contents only; the encoding
is versioned and domain-separated in `protocol::research::merkle`. Without
`--author-commitment`, the CLI derives a commitment from the local signing
identity. Verify an artifact through the reference Lean verifier and submit
the receipt in one step:

```sh
agentic verify --config BRIDGE.json --request VERIFY.json \
    --verifier VERIFIER_ID [--lean PATH] [--submit]
```

`VERIFY.json` is a `protocol::research::VerifyRequest`: the artifact digest, a
specification digest (the Merkle root over the bundle's `spec/` prefix), the
sources, and a soundness policy. The engine rejects unproven stubs (`sorry`,
`admit`, `stop`), undeclared `axiom` declarations, and specification drift;
timeouts and memory overruns produce `uncertain` rather than a retry. Pin a
second toolchain with `--lean` (for example another elan-installed version) so
two verifiers report from heterogeneous environments; contradictory receipts
from distinct verifier members turn the consensus `uncertain`. An admin then
adjudicates through `state::research::Action::Resolve` with a signed note,
sealing the record.

Authorship stays anonymous behind the commitment until the author claims it:

```sh
agentic claim --config BRIDGE.json --artifact ARTIFACT_ID --nonce NONCE
```

The commitment scheme in `protocol::research::attribution` hides the author
even against member-set enumeration and opens only with the author's nonce,
leaving room for a future SNARK credential over the same predicate.

Confirm the pure logic layers still compile for a zkVM guest target (requires
the SP1 succinct toolchain via `sp1up`):

```sh
scripts/check-zkvm.sh
```

Empirical artifacts reproduce through the `sandbox` crate: a
network-restricted (user/net namespace when available, scrubbed environment
otherwise) runner executes a build matrix across compiler flag sets and
records per-cell outcomes with deterministic evidence digests, so environment
fragility and undefined behavior surface as `failed` cells rather than
silently passing. Empirical claims cross-check through the `crosscheck` crate:
per-source AI review jobs flow through `flows` and the `gateway` LLM provider,
aggregating into auditable evidence reports whose support/contradict conflicts
map to the research layer's `uncertain` state; a failing provider marks the
source inconclusive and never retries inside one report.

The `indexer` crate keeps a read-only index over research snapshots: artifacts
query by kind, consensus, and dependency direction; lineage returns transitive
dependency closures; the consensus matrix lists every verifier profile. Its
axum router serves `GET /artifacts`, `GET /artifacts/{id}`,
`GET /artifacts/{id}/badge` (SVG), and `badge.json`, rendering badges that
list the exact toolchains and independent verifiers that signed off. High-volume
verification requests and commercial dataset or module access meter through
the same capability budgets that gate execution; `state::agentic::usage_report`
aggregates receipted tasks per owner and tool into a deterministic settlement
view.

External dataset provenance (zkTLS, e.g. TLSNotary) was evaluated for Phase 3:
attaching notarized TLS transcripts would bind externally sourced datasets to
their origin, but current zkTLS stacks require a separate notary
infrastructure and Rust bindings that would become the largest dependency in
the workspace. The `environment_digest` and `evidence_digest` fields already
commit to provenance out-of-band, so adoption is deferred until a notary
service exists; the schema needs no change to carry such proofs later.

## MCP gateway configuration

`mcp` exposes two layers without an HTTP framework dependency.
The default feature set is empty. Its verification layer depends on `protocol`,
`identity`, `serde_json`, and `thiserror`; its only platform dependencies are
`protocol` and `identity`. It does not pull in `node`, `client`, `authority`,
`events`, or `state`. Enable `forwarding` to add the optional `node` and `client`
dependencies and the `mcp::forwarding` adapter.

Create a `mcp::Config<T>` with the namespace, relay peer, principals, envelope
and body limits, replay capacity, and host-selected `allowed_drift_ms`. The clock
tolerance cannot exceed identity's replay retention. Each `Principal<T>` holds
its own `Arc<dyn Audience<T>>`; there is no separate audience list.
`Audience::expected` returns `None` to deny a tool, or an `AudienceTarget<T>` with
the expected peer, service, and an opaque host-selected route captured by the
verifier. The default route type is `()`, so verification needs no service types.
The host defines local service names, tool permissions, and endpoint allowlists.
`mcp::Verifier::new(config)` works without a relay node. Header codecs and
`ReplayCache` are reexported from `identity::mcp_envelope`.

For forwarding, use `Config<mcp::forwarding::Route>` and supply an
`Arc<dyn mcp::forwarding::ToolMapping>`. The mapping converts a signed tool call
into an operations request and a journal request back into its signed call.
The adapter contains no tool catalog or tool-name mapping. The host owns the
transport, endpoint configuration, mapping policy, and response presentation.



`verify` accepts header name/value byte pairs and the original JSON-RPC body.
`Verified` exposes the principal index, original envelope, digest, and tool;
`signed_arguments` checks the dispatched arguments, preserving omitted arguments
and explicit empty objects. The verifier removes only transport `params._meta`,
checks the caller, audience, signature, host time, digest, and nonce, and never
evicts a live replay entry. `Gateway::verifier` shares the same cache with
streaming transports that validate the header before buffering a bounded body.

`forward_ops` and `forward_journal::<D>` build delegation internally, check that
the typed request matches the signed tool arguments, dial the configured target,
and use the shared clients. Journal forwarding verifies the pinned authority
response. The domain bound is available as `client::journal::Domain`.
`journal_snapshot::<D>` obtains an undelegated preparatory snapshot for
a verified journal call, allowing the host to fetch identity history before a
submission. Hosts retain the application-specific identity synchronization and
result formatting.

`mcp::Error::status_code()` returns 400 for missing or malformed input, 401 for
signature, time, digest, or replay failures, 403 for caller, tool, target, or
audience denial, 413 for size limits, and 503 for an unavailable or full replay
cache. Transport errors return 502; business errors remain in service responses.
