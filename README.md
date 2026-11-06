# Shared federation libraries

A library-only Cargo workspace for JLUCraft identity, protocol, governance, networking, organization workflows, activity points, AI requests, and terminal runtime.

## Setup and structure

The protocol schema is defined in `crates/protocol/src/lib.rs`. Libraries live in `crates/`; cross-library acceptance inputs live in `tests/`. `events` provides office records and `client` provides general native clients. Game composition lives in the service host. Keep this checkout adjacent to its consumers: `federated-server`, `union-manager`, and `FollyLauncher`.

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
