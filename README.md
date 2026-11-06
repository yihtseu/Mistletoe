# Shared federation libraries

A library-only Cargo workspace for JLUCraft identity, protocol, governance, networking, organization workflows, activity points, AI requests, and terminal runtime.

## Setup and structure

The protocol schema is defined in `crates/protocol/src/lib.rs`. Libraries live in `crates/`; cross-library acceptance inputs live in `tests/`. `events` provides office records and `client` provides general native clients. Game composition lives in the service host. Keep this checkout adjacent to its active consumers: `federated-server` and `FollyLauncher`. Retain the retired `union-manager` checkout for migration reference and source contract checks.

## Protocol namespaces

`protocol::Namespace` contains an organization prefix and a numeric version.
`Namespace::default()` preserves every existing wire name, KAD key prefix, and
signing domain, including the trailing zero byte on signature domains. The
existing protocol constants remain the default compatibility API.

Set `NodeConfig.namespace` for transport and discovery. Caller-owned nodes supply
this namespace to requests; default protocol constants are resolved by the node.
Client trust configuration accepts an optional `namespace` object with
`organization` and `version`; document fetch inputs accept the same object.
Terminal node arguments accept `--organization` and `--protocol-version`.
Use `open_with_namespace`, `sign_with_namespace`, and `verify_with_namespace` for
identity logs, governance journals, and offline signatures. Default entry points
retain their original bytes. Namespace context is excluded from persisted signed
payloads and identity state serialization. Reopen history with its original
namespace; changing the namespace does not migrate existing signatures.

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
