# AGENTS.md — agentic-node

Follow `../AGENTS.md`. This repository hosts the independent permissioned agentic
MCP service and local signing bridge. It has no Minecraft or MUA integration.
Keep `../union-core` library-only; reusable deterministic rules belong there.
Agent private keys stay in the local bridge. Node services own their own keys.
External tool execution follows durable task authorization and writes its receipt
back through the same chain. Request-driven actions advance leases and expiry.

Keep development rules here and setup and operations in the root README.md.
Workspace records stay in ../TODO.md and ../PROBLEMS.md and are not committed.
Each batch requires `cargo fmt --check`,
`cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`,
and dsh review before local commit. Do not push or deploy without authorization.
