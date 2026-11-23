# TODO.md — Implementation Roadmap

This roadmap outlines the phased integration of a decentralized scientific
verification layer onto `federated-core`. Keep this file outside Git as a local
execution record unless explicitly merged into `README.md`.

---

## Phase 0: Verifier-Agnostic Research Domain & Artifact Ledger
> Goal: Add deterministic artifact registration, DAG attribution, and
> multi-receipt aggregation to the pure logic layers without coupling to any
> specific language or prover.

- [x] **Extend Protocol Schema (`crates/protocol/src/lib.rs`)**
  - [x] Define `ResearchArtifact` (`artifact_id`, `content_digest`, `kind`:
        `FormalSpec | ProofModule | CodeModule | Dataset | Experiment`,
        `dependencies: Vec<ArtifactId>`, `author_commitment`).
  - [x] Define `VerifierProfile` (`verifier_id`, `toolchain_name`,
        `toolchain_version`, `environment_digest`) to explicitly identify which
        compiler, proof kernel, or runtime produced a result.
  - [x] Define `VerificationReceipt` (`artifact_id`, `verifier_profile`,
        `status`: `Verified | Failed | Uncertain`, `evidence_digest`,
        `executor_signature`).
- [x] **Implement `ResearchDomain` (`crates/state`)**
  - [x] Implement the `Domain` trait to manage the artifact registry and
        validate acyclic dependency graphs (DAG) deterministically.
  - [x] Support aggregating multiple `VerificationReceipt` records per artifact
        from independent, heterogeneous executors and toolchains.
  - [x] Define conflict detection rules: if two authorized verifiers return
        contradictory statuses (`Verified` vs. `Failed`) for the same artifact,
        flag the artifact's consensus state as `uncertain`.
- [x] **Local Artifact CLI (`crates/agentic`)**
  - [x] Add a local subcommand to compute deterministic Merkle digests of
        research bundles, sign locally via `agentic bridge`, and submit to the
        federation log.
  - [x] Verify workspace constraints with `scripts/check-layers.py` and full
        workspace tests.

---

## Phase 1: Pluggable Formal Verification & Multi-Kernel Cross-Checking
> Goal: Standardize the upstream MCP verifier contract and eliminate
> single-kernel trust assumptions by supporting multiple formal toolchains.

- [x] **Standardize Upstream Verifier MCP Contract**
  - [x] Define a toolchain-agnostic MCP interface (inputs: artifact digest,
        specification hash, soundness policy; outputs: deterministic status,
        `VerifierProfile`, resource usage, and soundness audit summary).
- [x] **Implement Reference Formal Verifiers (External MCP Services)**
  - [x] Build the first plug-in verifier (e.g., Lean 4) enforcing strict
        soundness guards (rejecting unproven stubs such as `sorry`, undeclared
        axioms, or specification drift).
  - [x] Build a second independent verifier (e.g., Rocq/Coq, Isabelle, or an
        independent external proof-checker/export kernel) to demonstrate
        heterogeneous cross-checking on shared specifications or exported proof
        terms.
        Delivered as a pinned heterogeneous Lean toolchain (elan 4.35.0 vs
        4.36.0) with distinct environment digests; Rocq/Isabelle kernels remain
        a follow-up pending toolchain availability.
- [x] **End-to-End Multi-Node Workflow (`crates/agentic/tests/`)**
  - [x] Add integration tests covering artifact submission, `agent_apply` budget
        reservation, multi-verifier execution, soundness rejection, and
        cross-verifier disagreement triggering the `uncertain` state.

---

## Phase 2: Multi-Compiler Reproduction & AI Cross-Validation
> Goal: Extend verification beyond formal proofs to empirical code, datasets,
> and cross-disciplinary experiments.

- [x] **Heterogeneous Reproduction Sandbox (`mcp-repro-sandbox`)**
  - [x] Build isolated, network-restricted execution sandboxes supporting
        multi-compiler and multi-runtime build matrices (e.g., testing the same
        algorithmic or systems artifact across distinct compilers, architectures,
        or dependency snapshots to catch undefined behavior and environment
        fragility).
- [x] **AI Multi-Source Cross-Checker (`mcp-cross-checker`)**
  - [x] Use `crates/flows` and `crates/gateway` to orchestrate autonomous agents
        that cross-check submitted empirical claims against independent
        datasets, prior literature, and reproduction logs, outputting auditable
        evidence reports.
        Delivered in `crates/crosscheck` with deterministic aggregation and
        conflict-preserving evidence digests; tests run against a mock provider,
        live models attach through `gateway` provider configuration.
- [x] **Human-in-the-Loop Governance Resolution**
  - [x] Wire `uncertain` states (caused by execution timeouts, compiler
        discrepancies, or empirical conflicts) into explicit authorized
        `Resolve` workflows with signed adjudication notes.

---

## Phase 3: Privacy-Preserving Attribution & zkVM Readiness
> Goal: Enable anonymous blind review and verifiable state transitions without
> leaking unpublished work.

- [x] **Anonymous Submission & Selective Disclosure (`crates/identity`)**
  - [x] Extend `BindAttribute` with ZKP-backed eligibility credentials so
        researchers can submit artifacts and accumulate DAG attribution
        anonymously, disclosing identity only on demand.
        Delivered as nonce-hiding authorship commitments (hash-preimage ZKPoK
        in the random-oracle model) in `protocol::research::attribution` with
        on-demand disclosure via `ClaimAuthorship`; the digest-shaped
        commitment accepts a future SNARK credential without schema change.
- [x] **zkVM Compilation Verification**
  - [x] Confirm that `crates/protocol` and `crates/state` (including
        `ResearchDomain` transitions) compile cleanly to a zkVM guest target
        (such as SP1 or RISC Zero) for succinct, externally verifiable proofs.
- [x] **External Data Provenance (Optional)**
  - [x] Evaluate zkTLS integrations (e.g., TLSNotary) to attach tamper-evident
        origin proofs to externally sourced empirical datasets.
        Evaluated and deferred: notary infrastructure plus heavy bindings do not
        justify adoption yet; `evidence_digest`/`environment_digest` already
        carry provenance out-of-band and the schema needs no change to add such
        proofs later (see README "Research verification").

---

## Phase 4: Enterprise Retrieval & Metered Access
> Goal: Connect verified research directly to industry teams to eliminate the
> reproduction tax.

- [x] **Read-Only Indexer & Cross-Disciplinary Search**
  - [x] Subscribe to `crates/events` to maintain an external read-only index
        allowing enterprises to query verified artifacts by problem domain,
        dependency lineage, and verifier consensus matrix.
        Delivered in `crates/indexer` as a snapshot-driven read-only index
        (`from_snapshot`/`apply_snapshot`); `crates/events` carries office
        activities rather than a research event stream, so ingestion accepts
        replicated research snapshots from polling or a future subscription.
- [x] **Public Verification Badges**
  - [x] Expose a lightweight read-only API rendering verifiable badges that list
        the exact compilers, proof kernels, and independent nodes that signed
        off on an artifact.
- [x] **Metered Enterprise Access**
  - [x] Reuse existing `crates/state/src/agentic.rs` quota and budget mechanics
        to meter high-volume verification requests and commercial dataset or
        module access, leaving clean hooks for compliant settlement rails.
