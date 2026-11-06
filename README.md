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
alphabet. Request commitments recursively sort JSON keys, reject floating-point
parameters and batches, and omit only `params._meta`. Missing params becomes null.
HTTP integration is left to consumers. `OpsRequest.delegation` optionally holds
an envelope, tool name, and arguments. `client::ops::tool_request` is the shared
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
