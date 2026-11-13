# Agentic Node

An independent permissioned agentic MCP system. Signed identity governance admits
members and devices; Raft replicates tool registrations, bounded agent grants,
approvals, execution leases, and receipts. Agent reasoning and private keys stay
in the agent's local environment. Nodes execute approved external MCP calls.
There is no Minecraft or MUA integration.

The deterministic implementation lives in the adjacent `union-core` library
workspace. This repository supplies the node executable, HTTP transport, local
stdio signing bridge, and durable execution outbox. It uses MCP 2026-07-28 with
`server/discover` and per-request metadata.

## Build

Check out `union-core` and `agentic-node` beside each other, then run:

```sh
cargo build --locked
```

## Establish a network

Keep keys, configuration, and node data outside the checkout, for example under
`~/.local/share/agentic-node`. Create the parent directory first. Key files are
created with mode 0600 and never overwritten. Node data directories use mode
0700. The CLI prints public identity information after key creation.

```sh
agentic-node keygen --output /absolute/private/founder.key
agentic-node keygen --output /absolute/private/agent.key
```

Create a JSON array of voter multiaddresses, with each address ending in its
node's peer ID. Use 1, 3, 5, or 7 distinct voters. For example:

```json
["/ip4/127.0.0.1/tcp/4101/p2p/FOUNDER_PEER_ID"]
```

Create the signed network manifest, then enroll each additional voter and agent
as a separate member before starting the network:

```sh
agentic-node genesis --key /absolute/private/founder.key \
  --organization agents --group operators \
  --voters /absolute/private/voters.json --output /absolute/private/network.json
agentic-node enroll --manifest /absolute/private/network.json \
  --owner-key /absolute/private/founder.key --member-key /absolute/private/agent.key
```

The founding ceremony signs membership with both the chair key and the new member
key. The manifest contains public keys and signed records. Distribute it to all
voters and bridges and review the genesis pin through an independent channel.
Distribute each private key only to its owner. `enroll` edits the initial manifest
for a network that has not started. Live governance uses signed identity records.
The CLI creates one founding chair; the existing signed governance actions can add
chairs and change the recovery quorum.

## Run nodes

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
agentic-node serve --config /absolute/private/node.json --initialize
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

## Connect an agent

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
agentic-node bridge --config /absolute/private/bridge.json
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

## Governance and recovery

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

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

The integration test runs three voters, a separate stdio bridge process, and an
external MCP server through scoped grants, approval, floating-point arguments,
durable receipts, uncertain execution, restart, owner resolution, and revocation.
Read [AGENTS.md](AGENTS.md) before making changes. Every completed batch requires
dsh review before local commit.
