# Shared federation libraries

A library-only Cargo workspace for JLUCraft identity, protocol, governance, networking, organization workflows, activity points, AI requests, and terminal runtime.

## Setup and structure

The protocol schema is defined in `crates/protocol/src/lib.rs`. Libraries live in `crates/`; cross-library acceptance inputs live in `tests/`. `events` provides office records and `client` provides general native clients. Game composition lives in the service host. Keep this checkout adjacent to its active consumers: `federated-server` and `FollyLauncher`. Retain the retired `union-manager` checkout for migration reference and source contract checks.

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
or hyphens. Both versions must be positive. `Namespace::jlucraft()` in code
selects the existing JLUCraft bytes; `Namespace` has no `Default` implementation.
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

## MCP envelopes

`protocol` defines `McpAudience`, `McpClaims`, and `McpEnvelope`. The opt-in
`identity::mcp_envelope` module signs and verifies these claims. `Expected` supplies the audience, request, clock drift,
and a shared `ReplayCache`; verification inserts the nonce only after every check
passes. Keep one cache per acceptance boundary; its default capacity is 65,536.
Clock drift must not exceed the fixed 30-second replay retention after expiry.

Headers use unpadded base64url with a 4 KiB encoded limit. Public keys use
protobuf Ed25519 keys in standard padded base64; signatures use the same base64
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

Run `python3 scripts/check-contracts.py` to verify all six cross-language mirrors against the protocol authority; use `python3 scripts/check-contracts.py --self-test` to test the checker in isolation.

Read [AGENTS.md](AGENTS.md) before making changes.

## 作为库使用

`federation` assembles a node, durable identity history, a trust view, a governance
journal, and the enabled identity, governance, and event services. It defaults to
`state::EmptyDomain`. Applications supply configuration and implement `state::Domain`
for business transitions; no game crate is required.

```rust,no_run
use federation::{Config, Federation, Identity, Result, Storage};
use protocol::{Namespace, TrustGenesis};

async fn run(identity: Identity, genesis: TrustGenesis, storage: Storage) -> Result<()> {
    let mut genesis = genesis;
    genesis.namespace = Namespace::new("acme", 1)?;
    let config: Config = Config::new(identity, genesis, storage)?;
    let federation = Federation::start(config).await?;
    // Use federation.node(), trust_view(), and journal() in business hooks.
    tokio::signal::ctrl_c().await?;
    federation.shutdown().await?;
    federation.join().await
}
```

Use a persistent identity and a reviewed `TrustGenesis`. `Storage`
requires distinct `trust` and `journal` file paths with existing parent directories.
Missing constructor arguments fail to compile; invalid genesis, empty paths, and
invalid bindings return descriptive errors before starting the node.

`Config::new` enables all three services and creates a governance binding pinned
to the supplied identity genesis, addressed to the local peer, scoped to service
`governance` and the first founder's club. Adjust `config.binding` for another
club or service and `config.domain` for initial business state. Register the
service and grant its `read`, `write`, or `admin` permissions through signed
identity records before submitting governance commands. Assembly grants no
permissions automatically. Each instance owns a local journal; this API does not
configure replicated consensus.

Set `config.network.bootstrap` to known peer addresses, then use
`federation.synchronize(peer).await?` to pull and verify their signed identity
history. Synchronization is explicit; nodes must share the identity genesis and
protocol namespace. A failed synchronization makes the local trust view stale.
The local writer stays current until a synchronization failure or shutdown.
Reopen durable history with the same namespace, binding, and initial domain state.

`config.namespace` and `config.session_policy` override the corresponding network
fields. The session extension defaults to `None`. `config.access` defaults to
`AccessPolicy::Deny` and applies to business services registered through
`publish_service`; `take_incoming` yields their admitted sessions for application
hooks. Raw authority protocols use their existing signature and permission checks.
`Services` independently controls identity, governance, and event serving.
`shutdown` signals cancellation; `join` drains all service tasks and stops the node,
returning the first task error. Enabled protocols are registered before `start`
returns. Dropping the instance cancels its tasks.

## MCP envelope gateway

`federation-mcp` exposes the `mcp` library for signed-envelope authentication and
relay forwarding. It depends directly on `protocol`, `identity`, `node`, and
`client`, and has no HTTP framework dependency. The host owns its tool catalog,
transport, endpoint configuration, and response presentation.

Create a `mcp::Config` with the namespace, relay peer, registered `Principal`
peers and operations allowlists, envelope and body limits, and replay capacity.
Pass it with an `Arc<node::Node>` and one `Arc<dyn mcp::Audience>` per principal to
`mcp::Gateway::new`. `DefaultAudience` maps configured local tools to the relay's
`gateway` service and configured governance tools to a pinned `JournalTarget`
using the namespace's journal protocol. Wrap it with an `Audience` implementation
to select operations targets or supply another host policy. Unknown tools should
return `AudienceTarget::Denied`.

```rust,ignore
let gateway = mcp::Gateway::new(config, relay_node, audiences)?;
let verified = gateway.verify(
    headers.iter().map(|(name, value)| (name.as_str(), value.as_bytes())),
    &body,
)?;
let response = gateway.forward_ops(&verified, request).await?;
```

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
