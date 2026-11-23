#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Heterogeneous reproduction sandbox for empirical research artifacts.
//!
//! The sandbox executes an artifact's build and run steps across a matrix of
//! toolchains (distinct compilers, language standards, optimization levels, or
//! flag sets) inside an isolated, network-restricted environment and reports
//! an auditable [`ReproOutcome`] built from `protocol::research` contract
//! types, so a caller can file it directly as a `VerificationReceipt`.
//!
//! What the sandbox proves is **empirical reproducibility**: the artifact
//! builds and runs successfully in every matrix cell under the shared
//! [`SoundnessPolicy`] limits. It is not a formal soundness check — a fully
//! green matrix says the artifact reproduces in the recorded environment,
//! not that its claims are true. Formal and empirical verification stay
//! separate layers of the verification pipeline.
//!
//! Network restriction is the fragility probe: cells run either inside a
//! fresh user + network namespace (`unshare --user --net`, leaving only
//! loopback, which is down) or, when unprivileged namespaces are unavailable,
//! under `env -i` with a minimal PATH and HOME inside the materialization
//! directory. A cell cannot fetch undeclared dependencies or lean on ambient
//! environment state, so artifacts that silently require either fail or
//! surface the fragility in their diagnostics.
//!
//! Command convention: every `BuildStep` command is an argv vector executed
//! with the current working directory set to the materialized source
//! directory; sources are referenced by their relative bundle paths (for
//! example `gcc -std=c17 -O2 main.c -o app`). There is no `{src}` placeholder
//! substitution, so argv stays free of local paths and can feed the
//! deterministic evidence digest. A step's optional `run` argv executes once
//! after a successful build in the same directory.
//!
//! Digests, all SHA-256 over `protocol::research::merkle::frame`
//! length-prefixed fields with domain separators, and none of them fed by
//! wall-clock timestamps or local paths:
//!
//! - `VerifierProfile.environment_digest`:
//!   `ENVIRONMENT_DOMAIN || frame(isolation level) || frame(target OS) ||
//!   frame(target ARCH)`, so the two isolation levels commit to distinct
//!   environments.
//! - per-cell `CellOutcome.diagnostics_digest`:
//!   `DIAGNOSTICS_DOMAIN || frame(build stdout) || frame(build stderr) ||
//!   frame(run marker)`, where the run marker is `no-run` when the step has
//!   no run command, `run || frame(run stdout) || frame(run stderr)` when
//!   the run executed, or `skipped` when the build outcome prevented running.
//! - `ReproOutcome.evidence_digest`, documented on [`Sandbox::verify`].
//!
//! Degradation rule: [`Sandbox::detect`] probes `unshare --user --net true`
//! once; on success every cell command is wrapped in `unshare --user --net
//! --`, otherwise cells run under the scrubbed environment. Unavailable
//! namespace support never fails a run — it lowers the recorded isolation
//! level instead.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use protocol::research::merkle;
use protocol::research::{
    ArtifactId, MAX_AUDIT_VIOLATIONS, MAX_VERIFICATION_SOURCE_BYTES, MAX_VERIFICATION_SOURCE_FILES,
    ResourceUsage, SoundnessPolicy, SoundnessRule, SoundnessViolation, VerificationStatus,
    VerifierId, VerifierProfile,
};
use sha2::{Digest, Sha256};

pub use protocol::{self, Error, Result};

/// Domain separator binding sandbox evidence digests to reproduction runs.
pub const EVIDENCE_DOMAIN: &[u8] = b"federated-core/sandbox/evidence/v1";
/// Domain separator binding per-cell diagnostics digests to reproduction runs.
pub const DIAGNOSTICS_DOMAIN: &[u8] = b"federated-core/sandbox/diagnostics/v1";
/// Domain separator binding environment digests to the reproduction sandbox.
pub const ENVIRONMENT_DOMAIN: &[u8] = b"federated-core/sandbox/environment/v1";
/// Toolchain name recorded on every outcome.
pub const TOOLCHAIN_NAME: &str = "repro-sandbox";
/// Maximum number of build-matrix cells accepted in one reproduction request.
pub const MAX_MATRIX_CELLS: usize = 64;
/// Minimal PATH handed to the scrubbed-environment isolation level.
const SCRUBBED_PATH: &str = "/usr/bin:/bin";
/// Milliseconds between process polls while a cell phase is in flight.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Isolation level a sandbox was built with, detected once by
/// [`Sandbox::detect`] and recorded in the outcome's environment digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Isolation {
    /// Every cell command runs wrapped in `unshare --user --net --`, giving
    /// the cell a fresh user and network namespace (loopback only, down).
    Namespace,
    /// Fallback when unprivileged namespaces are unavailable: every cell
    /// command runs under `env -i` with a minimal PATH and HOME inside the
    /// materialization directory.
    ScrubbedEnv,
}

/// One build-matrix cell: a build command argv and an optional run command
/// argv executed after a successful build. Both run with the current working
/// directory set to the materialized source directory, so sources are
/// referenced by relative bundle paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildStep {
    /// Human-readable cell name recorded in the outcome and the evidence.
    pub name: String,
    /// Build command argv, e.g. `["gcc", "-std=c17", "-O2", "main.c", "-o", "app"]`.
    pub command: Vec<String>,
    /// Optional run command argv, e.g. `["./app"]`, executed after a
    /// successful build in the same directory.
    pub run: Option<Vec<String>>,
}

/// Heterogeneous reproduction request: the artifact bundle plus the matrix
/// of build steps to reproduce it under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproRequest {
    pub artifact_id: ArtifactId,
    /// Expected `protocol::research::merkle::root` over `sources`; a
    /// mismatch is a hard protocol error, not an outcome.
    pub content_digest: String,
    /// Artifact bundle as a deterministic path-to-content map.
    pub sources: BTreeMap<String, String>,
    /// Build-matrix cells, executed sequentially in order (determinism over
    /// parallelism).
    pub matrix: Vec<BuildStep>,
    /// Shared soundness policy; the sandbox enforces `timeout_ms` and
    /// `max_memory_bytes` per cell phase.
    pub policy: SoundnessPolicy,
}

/// Auditable result of one build-matrix cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellOutcome {
    pub step: BuildStep,
    pub status: VerificationStatus,
    /// Deterministic digest over the cell's captured diagnostics; see the
    /// module documentation for the framed encoding.
    pub diagnostics_digest: String,
    /// Combined wall-clock and peak memory across the cell's phases
    /// (`peak` is the max across phases, elapsed the sum).
    pub resource: ResourceUsage,
    pub violations: Vec<SoundnessViolation>,
}

/// Auditable outcome of one reproduction run; the `protocol::research`
/// contract types let a caller file it as a `VerificationReceipt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproOutcome {
    pub artifact_id: ArtifactId,
    /// `Verified` iff every cell is `Verified`; `Failed` if any cell is
    /// `Failed`; otherwise `Uncertain`.
    pub status: VerificationStatus,
    pub verifier_profile: VerifierProfile,
    pub cells: Vec<CellOutcome>,
    pub evidence_digest: String,
}

impl BuildStep {
    pub fn validate(&self) -> Result<()> {
        protocol::validate_identifier(&self.name)?;
        validate_argv("build command", &self.command)?;
        if let Some(run) = &self.run {
            validate_argv("run command", run)?;
        }
        Ok(())
    }
}

impl ReproRequest {
    pub fn validate(&self) -> Result<()> {
        self.artifact_id.validate()?;
        protocol::validate_digest(&self.content_digest)?;
        self.policy.validate()?;
        if self.sources.is_empty() {
            return Err(Error::protocol("reproduction bundle must not be empty"));
        }
        if self.sources.len() > MAX_VERIFICATION_SOURCE_FILES {
            return Err(Error::Capacity);
        }
        let mut bytes = 0usize;
        for (path, content) in &self.sources {
            protocol::validate_identifier(path)?;
            if path.starts_with('/')
                || path
                    .split('/')
                    .any(|part| part.is_empty() || part == ".." || part == ".")
            {
                return Err(Error::protocol(
                    "reproduction source paths must be relative and normalized",
                ));
            }
            bytes = bytes.checked_add(content.len()).ok_or(Error::Capacity)?;
        }
        if bytes > MAX_VERIFICATION_SOURCE_BYTES {
            return Err(Error::Capacity);
        }
        if self.matrix.is_empty() {
            return Err(Error::protocol("build matrix must not be empty"));
        }
        if self.matrix.len() > MAX_MATRIX_CELLS {
            return Err(Error::Capacity);
        }
        for step in &self.matrix {
            step.validate()?;
        }
        Ok(())
    }
}

impl CellOutcome {
    pub fn validate(&self) -> Result<()> {
        self.step.validate()?;
        protocol::validate_digest(&self.diagnostics_digest)?;
        if self.violations.len() > MAX_AUDIT_VIOLATIONS {
            return Err(Error::Capacity);
        }
        for violation in &self.violations {
            if violation.detail.len() > protocol::MAX_SERVICE_METADATA {
                return Err(Error::Capacity);
            }
        }
        if self.status == VerificationStatus::Verified && !self.violations.is_empty() {
            return Err(Error::protocol("verified cell cannot carry violations"));
        }
        Ok(())
    }
}

impl ReproOutcome {
    pub fn validate(&self) -> Result<()> {
        self.artifact_id.validate()?;
        self.verifier_profile.validate()?;
        protocol::validate_digest(&self.evidence_digest)?;
        if self.cells.len() > MAX_MATRIX_CELLS {
            return Err(Error::Capacity);
        }
        for cell in &self.cells {
            cell.validate()?;
        }
        if aggregate_status(&self.cells) != self.status {
            return Err(Error::protocol(
                "outcome status does not match the aggregated cell statuses",
            ));
        }
        Ok(())
    }
}

/// A reproduction sandbox with a fixed verifier identity and isolation level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sandbox {
    pub verifier_id: VerifierId,
    pub isolation: Isolation,
}

impl Sandbox {
    /// Pin a specific isolation level instead of detecting it.
    pub fn new(verifier_id: VerifierId, isolation: Isolation) -> Sandbox {
        Sandbox {
            verifier_id,
            isolation,
        }
    }

    /// Detect the strongest available isolation level once by probing
    /// `unshare --user --net true`. On failure the sandbox degrades to the
    /// scrubbed environment; the level is recorded in the profile.
    pub fn detect(verifier_id: VerifierId) -> Sandbox {
        let probe = Command::new("unshare")
            .args(["--user", "--net", "true"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let isolation = match probe {
            Ok(status) if status.success() => Isolation::Namespace,
            _ => Isolation::ScrubbedEnv,
        };
        Sandbox::new(verifier_id, isolation)
    }

    /// The profile recorded on every outcome: the sandbox toolchain name and
    /// crate version plus the deterministic environment digest over the
    /// isolation level and target OS/ARCH.
    pub fn profile(&self) -> VerifierProfile {
        VerifierProfile {
            verifier_id: self.verifier_id.clone(),
            toolchain_name: TOOLCHAIN_NAME.to_string(),
            toolchain_version: env!("CARGO_PKG_VERSION").to_string(),
            environment_digest: environment_digest(self.isolation),
        }
    }

    /// Reproduce the artifact across the request's build matrix.
    ///
    /// The flow: validate the request, recompute the bundle Merkle root and
    /// hard-reject on `content_digest` mismatch, materialize the bundle into
    /// a fresh temporary directory, then run each matrix cell sequentially
    /// (build command, then the run command after a successful build) under
    /// the sandbox isolation, enforcing the policy's wall-clock and memory
    /// limits per phase.
    ///
    /// Status mapping per cell: timeout, memory kills, spawn/poll failures,
    /// and signal deaths are `Uncertain`; a nonzero build or run exit is
    /// `Failed` with `ToolchainFailure` carrying the first diagnostic line
    /// (gcc diagnostics go to stderr); a clean build (and run, when present)
    /// without violations is `Verified`. The overall status is `Verified`
    /// iff every cell is `Verified`, `Failed` if any cell is `Failed`, and
    /// `Uncertain` otherwise.
    ///
    /// `evidence_digest` is SHA-256 over
    /// `EVIDENCE_DOMAIN ||` one framed cell record per cell, in matrix order:
    /// `frame(step name) || frame(command arg)* || frame(build exit code) ||
    /// frame(build stdout) || frame(build stderr) || frame(run marker)`,
    /// where the run marker is `no-run` when the step has no run command, or
    /// `run || frame(run arg)* || frame(run exit code) || frame(run stdout) ||
    /// frame(run stderr)` when the run executed, or `run || frame(run arg)* ||
    /// frame("skipped") || frame("") || frame("")` when the build outcome
    /// prevented running. Exit codes are decimal ASCII, `-1` when the phase
    /// produced no exit status (spawn failure, timeout, memory kill, signal
    /// death). No wall-clock timestamps or local paths feed the digest, so
    /// identical runs commit to identical evidence.
    pub fn verify(&self, request: &ReproRequest) -> Result<ReproOutcome> {
        request.validate()?;
        let files = || {
            request
                .sources
                .iter()
                .map(|(path, content)| (path.as_str(), content.as_bytes()))
        };
        let content_root = merkle::root(files())
            .ok_or_else(|| Error::protocol("reproduction bundle must not be empty"))?;
        if content_root != request.content_digest {
            return Err(Error::protocol(
                "content digest does not match the source bundle",
            ));
        }

        let tempdir = tempfile::tempdir()?;
        for (path, content) in &request.sources {
            let target = tempdir.path().join(path);
            if !target.starts_with(tempdir.path()) {
                return Err(Error::protocol("source path escapes the bundle directory"));
            }
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&target, content)?;
        }

        let mut cells = Vec::with_capacity(request.matrix.len());
        let mut records = Vec::with_capacity(request.matrix.len());
        for step in &request.matrix {
            let (cell, record) = self.run_cell(step, tempdir.path(), &request.policy);
            cells.push(cell);
            records.push(record);
        }
        Ok(ReproOutcome {
            artifact_id: request.artifact_id.clone(),
            status: aggregate_status(&cells),
            verifier_profile: self.profile(),
            cells,
            evidence_digest: evidence_digest(&records),
        })
    }

    fn run_cell(
        &self,
        step: &BuildStep,
        source_dir: &Path,
        policy: &SoundnessPolicy,
    ) -> (CellOutcome, CellRecord) {
        let mut violations = Vec::new();
        let build = self.run_phase(&step.command, source_dir, policy);
        let mut status = match classify_phase("build", &build, policy, &mut violations) {
            PhaseStatus::Passed => VerificationStatus::Verified,
            PhaseStatus::Failed => VerificationStatus::Failed,
            PhaseStatus::Uncertain => VerificationStatus::Uncertain,
        };
        let run = if status == VerificationStatus::Verified {
            step.run.as_ref().map(|argv| {
                let output = self.run_phase(argv, source_dir, policy);
                match classify_phase("run", &output, policy, &mut violations) {
                    PhaseStatus::Passed => {}
                    PhaseStatus::Failed => status = VerificationStatus::Failed,
                    PhaseStatus::Uncertain => status = VerificationStatus::Uncertain,
                }
                output
            })
        } else {
            None
        };
        let diagnostics = diagnostics_digest(step, &build, run.as_ref());
        let resource = ResourceUsage {
            elapsed_ms: build.elapsed_ms + run.as_ref().map_or(0, |run| run.elapsed_ms),
            peak_memory_bytes: run.as_ref().map_or(build.peak_memory_bytes, |run| {
                build.peak_memory_bytes.max(run.peak_memory_bytes)
            }),
        };
        let outcome = CellOutcome {
            step: step.clone(),
            status,
            diagnostics_digest: diagnostics,
            resource,
            violations,
        };
        let record = CellRecord {
            step: step.clone(),
            build,
            run,
        };
        (outcome, record)
    }

    fn run_phase(
        &self,
        argv: &[String],
        source_dir: &Path,
        policy: &SoundnessPolicy,
    ) -> PhaseOutput {
        let started = Instant::now();
        let mut command = wrapped_command(self.isolation, argv, source_dir);
        command
            .current_dir(source_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(cause) => {
                return PhaseOutput::empty(
                    started.elapsed(),
                    Termination::Toolchain(format!(
                        "failed to spawn `{}`: {cause}",
                        argv.first().map(String::as_str).unwrap_or("")
                    )),
                );
            }
        };

        let timeout = Duration::from_millis(policy.timeout_ms);
        let mut peak_memory_bytes = 0u64;
        let mut terminated = None;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {}
                Err(cause) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    terminated = Some(Termination::Toolchain(format!(
                        "failed to poll the sandboxed process: {cause}"
                    )));
                    break;
                }
            }
            peak_memory_bytes = peak_memory_bytes.max(sample_peak_memory_bytes(child.id()));
            if started.elapsed() > timeout {
                let _ = child.kill();
                let _ = child.wait();
                terminated = Some(Termination::Timeout);
                break;
            }
            if peak_memory_bytes > policy.max_memory_bytes {
                let _ = child.kill();
                let _ = child.wait();
                terminated = Some(Termination::MemoryLimit);
                break;
            }
            sleep(POLL_INTERVAL);
        }

        let output = match child.wait_with_output() {
            Ok(output) => output,
            Err(cause) => {
                return PhaseOutput::empty(
                    started.elapsed(),
                    Termination::Toolchain(format!(
                        "failed to collect the sandboxed process output: {cause}"
                    )),
                );
            }
        };
        let terminated = match (terminated, output.status.code()) {
            (Some(terminated), _) => Some(terminated),
            (None, None) => Some(Termination::Signal),
            (None, Some(_)) => None,
        };
        PhaseOutput {
            exit_code: output.status.code().map(i64::from).unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            peak_memory_bytes,
            terminated,
        }
    }
}

/// Deterministic digest of a sandbox environment: SHA-256 over the framed
/// fields (isolation level, target OS, target architecture) under
/// [`ENVIRONMENT_DOMAIN`], using `protocol::research::merkle::frame`
/// length-prefix framing. The two isolation levels commit to distinct
/// digests.
pub fn environment_digest(isolation: Isolation) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ENVIRONMENT_DOMAIN);
    for field in [
        isolation_level(isolation),
        std::env::consts::OS,
        std::env::consts::ARCH,
    ] {
        merkle::frame(&mut hasher, field.as_bytes());
    }
    merkle::hex(hasher.finalize())
}

fn isolation_level(isolation: Isolation) -> &'static str {
    match isolation {
        Isolation::Namespace => "namespace",
        Isolation::ScrubbedEnv => "scrubbed-env",
    }
}

fn validate_argv(label: &str, argv: &[String]) -> Result<()> {
    if argv.is_empty() {
        return Err(Error::protocol(format!("{label} must not be empty")));
    }
    for arg in argv {
        protocol::validate_identifier(arg)?;
    }
    Ok(())
}

/// Build the isolated command for one cell phase.
fn wrapped_command(isolation: Isolation, argv: &[String], source_dir: &Path) -> Command {
    match isolation {
        Isolation::Namespace => {
            let mut command = Command::new("unshare");
            command.args(["--user", "--net", "--"]);
            command.args(argv);
            command
        }
        Isolation::ScrubbedEnv => {
            let mut command = Command::new("env");
            command.arg("-i");
            command.arg(format!("PATH={SCRUBBED_PATH}"));
            command.arg(format!("HOME={}", source_dir.display()));
            command.args(argv);
            command
        }
    }
}

/// Overall status: `Verified` iff every cell is `Verified`, `Failed` if any
/// cell is `Failed`, otherwise `Uncertain`.
fn aggregate_status(cells: &[CellOutcome]) -> VerificationStatus {
    if cells
        .iter()
        .all(|cell| cell.status == VerificationStatus::Verified)
    {
        VerificationStatus::Verified
    } else if cells
        .iter()
        .any(|cell| cell.status == VerificationStatus::Failed)
    {
        VerificationStatus::Failed
    } else {
        VerificationStatus::Uncertain
    }
}

/// Deterministic per-cell diagnostics digest; see the module documentation
/// for the framed encoding.
fn diagnostics_digest(step: &BuildStep, build: &PhaseOutput, run: Option<&PhaseOutput>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DIAGNOSTICS_DOMAIN);
    merkle::frame(&mut hasher, build.stdout.as_bytes());
    merkle::frame(&mut hasher, build.stderr.as_bytes());
    match (&step.run, run) {
        (None, _) => merkle::frame(&mut hasher, b"no-run"),
        (Some(_), Some(run)) => {
            merkle::frame(&mut hasher, b"run");
            merkle::frame(&mut hasher, run.stdout.as_bytes());
            merkle::frame(&mut hasher, run.stderr.as_bytes());
        }
        (Some(_), None) => merkle::frame(&mut hasher, b"skipped"),
    }
    merkle::hex(hasher.finalize())
}

/// Deterministic run-wide evidence digest; see [`Sandbox::verify`] for the
/// framed per-cell encoding.
fn evidence_digest(records: &[CellRecord]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(EVIDENCE_DOMAIN);
    for record in records {
        merkle::frame(&mut hasher, record.step.name.as_bytes());
        for arg in &record.step.command {
            merkle::frame(&mut hasher, arg.as_bytes());
        }
        merkle::frame(&mut hasher, record.build.exit_code.to_string().as_bytes());
        merkle::frame(&mut hasher, record.build.stdout.as_bytes());
        merkle::frame(&mut hasher, record.build.stderr.as_bytes());
        match &record.step.run {
            None => merkle::frame(&mut hasher, b"no-run"),
            Some(argv) => {
                merkle::frame(&mut hasher, b"run");
                for arg in argv {
                    merkle::frame(&mut hasher, arg.as_bytes());
                }
                match &record.run {
                    Some(run) => {
                        merkle::frame(&mut hasher, run.exit_code.to_string().as_bytes());
                        merkle::frame(&mut hasher, run.stdout.as_bytes());
                        merkle::frame(&mut hasher, run.stderr.as_bytes());
                    }
                    None => {
                        merkle::frame(&mut hasher, b"skipped");
                        merkle::frame(&mut hasher, b"");
                        merkle::frame(&mut hasher, b"");
                    }
                }
            }
        }
    }
    merkle::hex(hasher.finalize())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Termination {
    Timeout,
    MemoryLimit,
    Toolchain(String),
    Signal,
}

#[derive(Debug)]
struct PhaseOutput {
    /// Process exit code, `-1` when the phase produced no exit status.
    exit_code: i64,
    stdout: String,
    stderr: String,
    elapsed_ms: u64,
    peak_memory_bytes: u64,
    /// `Some` when the phase did not complete normally.
    terminated: Option<Termination>,
}

impl PhaseOutput {
    fn empty(elapsed: Duration, terminated: Termination) -> PhaseOutput {
        PhaseOutput {
            exit_code: -1,
            stdout: String::new(),
            stderr: String::new(),
            elapsed_ms: elapsed.as_millis() as u64,
            peak_memory_bytes: 0,
            terminated: Some(terminated),
        }
    }
}

/// Internal per-cell record keeping the captured phase outputs for the
/// evidence digest; the public `CellOutcome` carries only their digests.
#[derive(Debug)]
struct CellRecord {
    step: BuildStep,
    build: PhaseOutput,
    run: Option<PhaseOutput>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PhaseStatus {
    Passed,
    Failed,
    Uncertain,
}

/// Classify one phase result, pushing the matching violation: resource kills
/// and infrastructure failures are `Uncertain`; a nonzero exit with captured
/// diagnostics is `Failed`.
fn classify_phase(
    label: &str,
    phase: &PhaseOutput,
    policy: &SoundnessPolicy,
    violations: &mut Vec<SoundnessViolation>,
) -> PhaseStatus {
    match &phase.terminated {
        Some(Termination::Timeout) => {
            push_violation(
                violations,
                SoundnessRule::Timeout,
                format!(
                    "{label} exceeded the policy timeout of {} ms",
                    policy.timeout_ms
                ),
            );
            PhaseStatus::Uncertain
        }
        Some(Termination::MemoryLimit) => {
            push_violation(
                violations,
                SoundnessRule::MemoryLimit,
                format!(
                    "{label} exceeded the policy memory limit of {} bytes (peak {} bytes)",
                    policy.max_memory_bytes, phase.peak_memory_bytes
                ),
            );
            PhaseStatus::Uncertain
        }
        Some(Termination::Toolchain(detail)) => {
            push_violation(
                violations,
                SoundnessRule::ToolchainFailure,
                format!("{label}: {detail}"),
            );
            PhaseStatus::Uncertain
        }
        Some(Termination::Signal) => {
            push_violation(
                violations,
                SoundnessRule::ToolchainFailure,
                format!("{label} terminated without an exit status"),
            );
            PhaseStatus::Uncertain
        }
        None if phase.exit_code != 0 => {
            let detail = first_diagnostic_line(&phase.stderr, &phase.stdout).unwrap_or_else(|| {
                format!("exited with code {} without diagnostics", phase.exit_code)
            });
            push_violation(
                violations,
                SoundnessRule::ToolchainFailure,
                format!("{label} failed: {detail}"),
            );
            PhaseStatus::Failed
        }
        None => PhaseStatus::Passed,
    }
}

fn push_violation(violations: &mut Vec<SoundnessViolation>, rule: SoundnessRule, detail: String) {
    let detail: String = detail
        .chars()
        .take(protocol::MAX_SERVICE_METADATA)
        .collect();
    if !violations
        .iter()
        .any(|violation| violation.rule == rule && violation.detail == detail)
    {
        violations.push(SoundnessViolation { rule, detail });
    }
}

/// First compiler/run diagnostic: prefer the first `error:` line on stderr
/// (gcc writes diagnostics to stderr), then the first non-empty stderr line,
/// then the first non-empty stdout line.
fn first_diagnostic_line(stderr: &str, stdout: &str) -> Option<String> {
    fn first_line(text: &str) -> Option<String> {
        text.lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(|line| line.chars().take(protocol::MAX_SERVICE_METADATA).collect())
    }
    stderr
        .lines()
        .map(str::trim)
        .find(|line| line.contains("error:"))
        .map(|line| line.chars().take(protocol::MAX_SERVICE_METADATA).collect())
        .or_else(|| first_line(stderr))
        .or_else(|| first_line(stdout))
}

/// Best-effort peak resident set size from `/proc/<pid>/status` (VmHWM), in
/// bytes; `0` when unavailable (process exited, or not on Linux).
fn sample_peak_memory_bytes(pid: u32) -> u64 {
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return 0;
    };
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmHWM:") {
            let kib: u64 = value
                .trim()
                .trim_end_matches(" kB")
                .trim()
                .parse()
                .unwrap_or(0);
            return kib.saturating_mul(1024);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use protocol::research::{SoundnessPolicy, SoundnessRule};

    use super::*;

    const HELLO_C: &str = "#include <stdio.h>\nint main(void) { puts(\"hello\"); return 0; }\n";
    const UNUSED_C: &str = "int main(void) { int unused = 0; return 0; }\n";
    const EXIT3_C: &str = "int main(void) { return 3; }\n";

    fn sandbox() -> Sandbox {
        Sandbox::detect(VerifierId("verifier-repro".into()))
    }

    fn policy() -> SoundnessPolicy {
        SoundnessPolicy {
            reject_unproven_stubs: false,
            reject_undeclared_axioms: false,
            reject_specification_drift: false,
            timeout_ms: 60_000,
            max_memory_bytes: 1 << 32,
        }
    }

    fn gcc_step(name: &str, flags: &[&str], run: Option<Vec<String>>) -> BuildStep {
        let mut command = vec!["gcc".to_string()];
        command.extend(flags.iter().map(|flag| flag.to_string()));
        command.push("main.c".to_string());
        command.push("-o".to_string());
        command.push("app".to_string());
        BuildStep {
            name: name.to_string(),
            command,
            run,
        }
    }

    fn run_app() -> Option<Vec<String>> {
        Some(vec!["./app".to_string()])
    }

    fn hello_matrix() -> Vec<BuildStep> {
        vec![
            gcc_step("c11-O0", &["-std=c11", "-O0"], run_app()),
            gcc_step("c17-O2", &["-std=c17", "-O2"], run_app()),
            gcc_step(
                "c23-O3-werror",
                &["-std=c23", "-O3", "-Wall", "-Werror"],
                run_app(),
            ),
        ]
    }

    fn sources(main_c: &str) -> BTreeMap<String, String> {
        BTreeMap::from([("main.c".to_string(), main_c.to_string())])
    }

    fn request(main_c: &str, matrix: Vec<BuildStep>, policy: SoundnessPolicy) -> ReproRequest {
        let sources = sources(main_c);
        let content_digest = merkle::root(
            sources
                .iter()
                .map(|(path, content)| (path.as_str(), content.as_bytes())),
        )
        .expect("non-empty bundle");
        ReproRequest {
            artifact_id: ArtifactId("artifact-repro".into()),
            content_digest,
            sources,
            matrix,
            policy,
        }
    }

    fn violation(cell: &CellOutcome, rule: SoundnessRule) -> Option<&SoundnessViolation> {
        cell.violations
            .iter()
            .find(|violation| violation.rule == rule)
    }

    #[test]
    fn trivial_program_verifies_across_the_gcc_matrix() {
        let outcome = sandbox()
            .verify(&request(HELLO_C, hello_matrix(), policy()))
            .expect("reproduction runs");
        assert_eq!(outcome.status, VerificationStatus::Verified);
        assert_eq!(outcome.cells.len(), 3);
        assert!(
            outcome
                .cells
                .iter()
                .all(|cell| cell.status == VerificationStatus::Verified),
            "cells: {:?}",
            outcome.cells
        );
        assert!(outcome.cells.iter().all(|cell| cell.violations.is_empty()));
        outcome.validate().expect("outcome passes validation");
        assert_eq!(outcome.verifier_profile, sandbox().profile());
        assert_eq!(outcome.verifier_profile.toolchain_name, TOOLCHAIN_NAME);
    }

    #[test]
    fn werror_cell_fails_and_fails_the_outcome() {
        let matrix = vec![
            gcc_step("c11-O0", &["-std=c11", "-O0"], run_app()),
            gcc_step(
                "c17-werror",
                &["-std=c17", "-O2", "-Wall", "-Werror"],
                run_app(),
            ),
        ];
        let outcome = sandbox()
            .verify(&request(UNUSED_C, matrix, policy()))
            .expect("reproduction runs");
        assert_eq!(outcome.status, VerificationStatus::Failed);
        assert_eq!(outcome.cells[0].status, VerificationStatus::Verified);
        assert_eq!(outcome.cells[1].status, VerificationStatus::Failed);
        let violation = violation(&outcome.cells[1], SoundnessRule::ToolchainFailure)
            .expect("toolchain failure recorded");
        assert!(
            violation.detail.contains("unused"),
            "detail: {}",
            violation.detail
        );
        assert!(
            violation.detail.contains("main.c"),
            "diagnostic carries the source path: {}",
            violation.detail
        );
        outcome.validate().expect("failed outcome stays consistent");
    }

    #[test]
    fn nonzero_run_exit_fails_the_cell() {
        let matrix = vec![gcc_step("c11", &["-std=c11", "-O0"], run_app())];
        let outcome = sandbox()
            .verify(&request(EXIT3_C, matrix, policy()))
            .expect("reproduction runs");
        assert_eq!(outcome.status, VerificationStatus::Failed);
        let violation = violation(&outcome.cells[0], SoundnessRule::ToolchainFailure)
            .expect("toolchain failure recorded");
        assert!(
            violation.detail.contains("exited with code 3"),
            "detail: {}",
            violation.detail
        );
    }

    #[test]
    fn run_step_exceeding_the_timeout_is_uncertain() {
        let mut policy = policy();
        policy.timeout_ms = 1_000;
        let matrix = vec![gcc_step(
            "c11",
            &["-std=c11", "-O0"],
            Some(vec!["/bin/sleep".to_string(), "30".to_string()]),
        )];
        let started = Instant::now();
        let outcome = sandbox()
            .verify(&request(HELLO_C, matrix, policy))
            .expect("reproduction runs");
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "timed-out cell must be killed, not waited out"
        );
        assert_eq!(outcome.status, VerificationStatus::Uncertain);
        assert_eq!(outcome.cells[0].status, VerificationStatus::Uncertain);
        let violation = violation(&outcome.cells[0], SoundnessRule::Timeout)
            .expect("timeout violation recorded");
        assert!(
            violation.detail.contains("1000"),
            "detail: {}",
            violation.detail
        );
        outcome
            .validate()
            .expect("uncertain outcome stays consistent");
    }

    #[test]
    fn content_digest_mismatch_is_a_hard_error() {
        let mut tampered = request(
            HELLO_C,
            vec![gcc_step("c11", &["-std=c11", "-O0"], None)],
            policy(),
        );
        tampered.content_digest = protocol::digest(b"tampered bundle");
        assert!(sandbox().verify(&tampered).is_err());
    }

    #[test]
    fn evidence_digest_is_identical_across_runs() {
        let request = request(HELLO_C, hello_matrix(), policy());
        let sandbox = sandbox();
        let first = sandbox.verify(&request).expect("first run");
        let second = sandbox.verify(&request).expect("second run");
        assert_eq!(first.evidence_digest, second.evidence_digest);
        assert_eq!(first.status, second.status);
        assert_eq!(first.verifier_profile, second.verifier_profile);
        for (a, b) in first.cells.iter().zip(second.cells.iter()) {
            assert_eq!(a.diagnostics_digest, b.diagnostics_digest);
        }
        let mut smaller = request.clone();
        smaller.matrix.pop();
        let third = sandbox.verify(&smaller).expect("smaller matrix run");
        assert_ne!(
            first.evidence_digest, third.evidence_digest,
            "a different matrix must commit to different evidence"
        );
    }

    #[test]
    fn isolation_levels_yield_distinct_environment_digests() {
        let verifier_id = VerifierId("verifier-repro".into());
        let namespace = Sandbox::new(verifier_id.clone(), Isolation::Namespace);
        let scrubbed = Sandbox::new(verifier_id, Isolation::ScrubbedEnv);
        assert_eq!(namespace.profile().toolchain_name, TOOLCHAIN_NAME);
        assert_eq!(
            namespace.profile().toolchain_version,
            env!("CARGO_PKG_VERSION")
        );
        assert_ne!(
            namespace.profile().environment_digest,
            scrubbed.profile().environment_digest
        );
        namespace
            .profile()
            .validate()
            .expect("namespace profile passes protocol validation");
        scrubbed
            .profile()
            .validate()
            .expect("scrubbed profile passes protocol validation");
        let detected = sandbox();
        detected
            .profile()
            .validate()
            .expect("detected profile passes protocol validation");
        assert_eq!(
            detected.isolation,
            sandbox().isolation,
            "isolation detection is stable within a process"
        );
    }

    #[test]
    fn request_validation_rejects_oversized_matrix_and_bad_paths() {
        let cell = || gcc_step("cell", &["-std=c11"], None);

        let oversized = request(HELLO_C, vec![cell(); MAX_MATRIX_CELLS + 1], policy());
        assert!(matches!(
            oversized.validate(),
            Err(protocol::Error::Capacity)
        ));
        assert!(sandbox().verify(&oversized).is_err());

        let empty_matrix = request(HELLO_C, vec![], policy());
        assert!(empty_matrix.validate().is_err());

        for bad_path in ["../evil.c", "/abs.c", "a//b.c", "a/./b.c"] {
            let mut bad_sources = sources(HELLO_C);
            bad_sources.insert(bad_path.to_string(), HELLO_C.to_string());
            let content_digest = merkle::root(
                bad_sources
                    .iter()
                    .map(|(path, content)| (path.as_str(), content.as_bytes())),
            )
            .expect("non-empty bundle");
            let bad = ReproRequest {
                artifact_id: ArtifactId("artifact-repro".into()),
                content_digest,
                sources: bad_sources,
                matrix: vec![cell()],
                policy: policy(),
            };
            assert!(bad.validate().is_err(), "{bad_path} must be rejected");
        }

        let no_command = request(
            HELLO_C,
            vec![BuildStep {
                name: "cell".to_string(),
                command: vec![],
                run: None,
            }],
            policy(),
        );
        assert!(no_command.validate().is_err());

        let empty_run = request(
            HELLO_C,
            vec![BuildStep {
                name: "cell".to_string(),
                command: vec!["gcc".to_string()],
                run: Some(vec![]),
            }],
            policy(),
        );
        assert!(empty_run.validate().is_err());

        let mut huge_sources = sources(HELLO_C);
        huge_sources.insert(
            "big.c".to_string(),
            "x".repeat(MAX_VERIFICATION_SOURCE_BYTES + 1),
        );
        let content_digest = merkle::root(
            huge_sources
                .iter()
                .map(|(path, content)| (path.as_str(), content.as_bytes())),
        )
        .expect("non-empty bundle");
        let huge = ReproRequest {
            artifact_id: ArtifactId("artifact-repro".into()),
            content_digest,
            sources: huge_sources,
            matrix: vec![cell()],
            policy: policy(),
        };
        assert!(matches!(huge.validate(), Err(protocol::Error::Capacity)));
    }

    #[test]
    fn scrubbed_env_isolation_runs_cells() {
        let sandbox = Sandbox::new(VerifierId("verifier-repro".into()), Isolation::ScrubbedEnv);
        let matrix = vec![gcc_step("c11", &["-std=c11", "-O0"], run_app())];
        let outcome = sandbox
            .verify(&request(HELLO_C, matrix, policy()))
            .expect("scrubbed-environment cell runs");
        assert_eq!(outcome.status, VerificationStatus::Verified);
        assert_eq!(
            outcome.verifier_profile.environment_digest,
            environment_digest(Isolation::ScrubbedEnv)
        );
    }
}
