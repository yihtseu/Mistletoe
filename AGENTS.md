# AGENTS.md — federated-core

Read [README.md](README.md) for project scope, setup, usage, and operations.
This is an independent permissioned agentic MCP project. This file owns its
development rules.

## Documentation ownership

Keep project documentation in this root AGENTS.md and README.md only. Do not add
nested documentation, duplicate instructions, separate changelogs, or local skill
files. Keep required license and attribution files. Machine-local execution
records stay outside Git; use existing owner-provided records when supplied.
Write new documentation in American English.

## Development boundaries

All crates belong to one Cargo workspace, share its version and dependency
declarations, and use the root Cargo.lock. Libraries and the agentic
executable live in crates/. The executable assembles the shared federation,
identity, state, journal, and MCP libraries. Do not create a separate project shell,
lockfile, or copied contract for it. Cross-library integration tests live in tests/;
the node's live workflow lives in crates/agentic/tests/.

The protocol schema belongs in crates/protocol/src/lib.rs. Keep deterministic
agentic transitions in state, signed governance and persistence in their existing
libraries, and network execution in the node. Lower libraries must not depend on
the executable. Preserve the MCP verifier's isolated default dependencies and
opt-in forwarding. Development must work from this checkout alone.

Agent private keys stay in the local signing bridge; nodes own their own keys.
Check signatures, time, revocation, audience, and permissions on the server.
External operations follow durable authorization and save their receipts before
completion. Never automatically repeat an operation with an uncertain result.
Use request-driven Tick actions for business expiry. Keep keys and local
configuration outside the checkout; secret files use mode 0600.

Use thiserror Error enums; do not unwrap or panic in library code. Do not add
allow, expect, ignore, lint suppressions, audit exceptions, or skipped failure
branches. Define shared types and constants once.
Remove dead code. Add dependencies only when existing ones cannot express the work;
leave dependency upgrades to Dependabot unless the owner authorizes an exception.

Preserve existing changes and Git history. Use lowercase Conventional Commits,
one logical change per commit, and git mv for moves. Do not push, create remote
repositories, or deploy without owner authorization.

Finish each batch before validation, run the commands below, resolve failures,
and obtain dsh review before local commit. Reuse successful results for unchanged
inputs and reuse existing build artifacts. Do not remove another process's outputs.
Verify workflows as a whole; avoid probes, smoke checks, acceptance matrices,
file-hash checks, and speculative test points. Do not add support for another
protocol version or a parallel implementation without owner consent.

```sh
python3 scripts/check-layers.py
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```
