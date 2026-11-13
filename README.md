# Shared federation libraries

A library-only Cargo workspace for JLUCraft identity, protocol, governance, networking, organization workflows, activity points, AI requests, and terminal runtime.

## Setup and structure

The protocol schema is defined in `crates/protocol/src/lib.rs`. Libraries live in `crates/`; cross-library acceptance inputs live in `tests/`. `events` provides office records and `client` provides general native clients. This library workspace builds and validates independently. JLUCraft's game products use the central skin station and do not consume these libraries.

## Packages and versions

The twelve library packages share version `0.2.0`, Rust edition 2024, and the
workspace license and repository metadata. The minimum Rust version is `1.89.0`,
inferred from the highest declared requirement in the current locked dependency
graph, `uuid 1.28.0`. Validation uses Rust `1.99.1`; the minimum toolchain has not
been tested separately.

| Package | Rust library name |
| --- | --- |
| `federation-protocol` | `protocol` |
| `federation-identity` | `identity` |
| `federation-state` | `state` |
| `federation-journal` | `journal` |
| `federation-node` | `node` |
| `federation-authority` | `authority` |
| `federation-client` | `client` |
| `federation-events` | `events` |
| `federation-flows` | `flows` |
| `federation-llm-gateway` | `llm_gateway` |
| `federation-terminal-runtime` | `terminal_runtime` |
| `federation` | `federation` |

Package names identify crates.io artifacts; `[lib].name` preserves existing Rust
imports. Keep the dependency key as the existing name and select the package
For a sibling checkout, use:

```toml
[dependencies]
protocol = { package = "federation-protocol", version = "0.2.0", path = "../union-core/crates/protocol" }
federation = { version = "0.2.0", path = "../union-core/crates/federation" }
```

This keeps `use protocol::Namespace` and `use federation::Federation` unchanged.
The path selects local source, while the version checks compatibility and remains
in the packaged dependency declaration. For registry use, omit `path` and retain
the dependency key, package, and version. Hyphenated dependency keys such as
`llm-gateway` are spelled with underscores in Rust imports.

Library releases move together using the shared workspace version. During the
`0.2` series, compatible fixes use patch versions and incompatible API changes
advance the minor version. Internal library dependencies carry the same version
requirement as the workspace release. `union-tests` is the acceptance harness,
keeps its existing package name, and is excluded from the library release set.
Release validation does not publish packages. The existing GPL-3.0 `LICENSE`
file must be reconciled with the MIT package metadata before actual publication.

## Protocol namespaces

`protocol::Namespace` contains `organization`, `wire_version`, and
`signing_version`. Organizations contain 1–64 lowercase ASCII letters, digits,
or hyphens. Both versions must be positive. `Namespace::builtin()` in code
selects the compile-time default organization namespace; `Namespace` has no `Default` implementation.
Wire versions select transport protocols and KAD keys. Signing versions select
all three signature domains and default to 1 independently of the wire version.
The existing protocol constants retain the original JLUCraft bytes.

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

The build variable `UNION_ORGANIZATION` selects the compiled default organization,
which is `jlucraft` when unset; without an override, protocol bytes remain unchanged.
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
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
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
The independent `agentic-node` repository supplies the executable service and
local signing bridge; this workspace remains library-only.

## MCP gateway configuration

`federation-mcp` exposes two layers without an HTTP framework dependency.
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
