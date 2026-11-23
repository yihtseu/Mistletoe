use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use protocol::research::merkle;
use protocol::research::{
    ResourceUsage, SoundnessRule, SoundnessViolation, VerificationStatus, VerifierId,
    VerifierProfile, VerifyOutcome, VerifyRequest,
};
use protocol::{Error, Result};
use sha2::{Digest, Sha256};

use crate::Toolchain;
use crate::scan;

/// Domain separator binding evidence digests to verifier runs.
pub const EVIDENCE_DOMAIN: &[u8] = b"federated-core/verifier/evidence/v1";
/// Documented bundle entry point elaborated by the reference engine.
pub const ENTRY_POINT: &str = "Main.lean";
/// Bundle prefix holding the artifact's specification.
pub const SPEC_PREFIX: &str = "spec";
/// Milliseconds between process polls while a verification run is in flight.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Reference Lean 4 verifier engine: materializes an artifact bundle, applies
/// the shared soundness policy, and elaborates the bundle's `Main.lean` with
/// the detected toolchain.
pub struct LeanEngine {
    toolchain: Toolchain,
    verifier_id: VerifierId,
}

impl LeanEngine {
    pub fn new(toolchain: Toolchain, verifier_id: VerifierId) -> LeanEngine {
        LeanEngine {
            toolchain,
            verifier_id,
        }
    }

    /// The toolchain-agnostic profile recorded on every outcome.
    pub fn profile(&self) -> VerifierProfile {
        VerifierProfile {
            verifier_id: self.verifier_id.clone(),
            toolchain_name: self.toolchain.name.clone(),
            toolchain_version: self.toolchain.version.clone(),
            environment_digest: self.toolchain.environment_digest(),
        }
    }

    /// Verify one artifact bundle against its declared digests and policy.
    ///
    /// The flow is: validate the request, recompute the bundle Merkle root and
    /// hard-reject on `content_digest` mismatch, materialize the bundle into a
    /// fresh temporary directory, apply the static soundness guards (stub scan,
    /// axiom scan, specification drift), then run `lean Main.lean` under the
    /// policy's wall-clock and memory limits.
    ///
    /// `evidence_digest` is `sha256` over
    /// `EVIDENCE_DOMAIN || frame(version) || frame(exit_code) ||
    /// frame(stdout) || frame(stderr)` using `merkle::frame` length-prefix
    /// framing. The exit code is encoded as decimal ASCII, `-1` when the
    /// process produced no exit status (spawn failure, timeout or memory kill,
    /// signal death). No wall-clock timestamps or local paths feed the digest,
    /// so identical runs commit to identical evidence.
    ///
    /// Status mapping: timeout or memory kills, toolchain spawn/IO failures,
    /// and signal deaths are `Uncertain`; stub, axiom, drift, and lean
    /// `error:` diagnostics are `Failed`; a clean exit-0 run without
    /// violations is `Verified`.
    pub fn verify(&self, request: &VerifyRequest) -> Result<VerifyOutcome> {
        request.validate()?;
        let files = || {
            request
                .sources
                .iter()
                .map(|(path, content)| (path.as_str(), content.as_bytes()))
        };
        let content_root = merkle::root(files())
            .ok_or_else(|| Error::protocol("verification bundle must not be empty"))?;
        if content_root != request.content_digest {
            return Err(Error::protocol(
                "content digest does not match the source bundle",
            ));
        }
        if !request.sources.contains_key(ENTRY_POINT) {
            return Err(Error::protocol(format!(
                "artifact bundle must contain the {ENTRY_POINT} entry point"
            )));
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

        let mut violations = Vec::new();
        static_guards(request, &mut violations);

        let started = Instant::now();
        let resource;
        let exit_code;
        let stdout;
        let stderr;
        let mut uncertain = false;

        let mut child = match Command::new(&self.toolchain.lean)
            .arg(ENTRY_POINT)
            .current_dir(tempdir.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(cause) => {
                push_violation(
                    &mut violations,
                    SoundnessRule::ToolchainFailure,
                    format!("failed to spawn lean: {cause}"),
                );
                exit_code = -1;
                stdout = String::new();
                stderr = String::new();
                resource = ResourceUsage {
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    peak_memory_bytes: 0,
                };
                let evidence =
                    evidence_digest(&self.toolchain.version, exit_code, &stdout, &stderr);
                return Ok(self.outcome(
                    request,
                    VerificationStatus::Uncertain,
                    resource,
                    violations,
                    evidence,
                ));
            }
        };

        let timeout = Duration::from_millis(request.policy.timeout_ms);
        let mut peak_memory_bytes = 0u64;
        let mut killed: Option<SoundnessRule> = None;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {}
                Err(cause) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    push_violation(
                        &mut violations,
                        SoundnessRule::ToolchainFailure,
                        format!("failed to poll lean: {cause}"),
                    );
                    uncertain = true;
                    killed = Some(SoundnessRule::ToolchainFailure);
                    break;
                }
            }
            peak_memory_bytes = peak_memory_bytes.max(sample_peak_memory_bytes(child.id()));
            if started.elapsed() > timeout {
                let _ = child.kill();
                let _ = child.wait();
                killed = Some(SoundnessRule::Timeout);
                push_violation(
                    &mut violations,
                    SoundnessRule::Timeout,
                    format!(
                        "lean exceeded the policy timeout of {} ms",
                        request.policy.timeout_ms
                    ),
                );
                break;
            }
            if peak_memory_bytes > request.policy.max_memory_bytes {
                let _ = child.kill();
                let _ = child.wait();
                killed = Some(SoundnessRule::MemoryLimit);
                push_violation(
                    &mut violations,
                    SoundnessRule::MemoryLimit,
                    format!(
                        "lean exceeded the policy memory limit of {} bytes (peak {peak_memory_bytes} bytes)",
                        request.policy.max_memory_bytes
                    ),
                );
                break;
            }
            sleep(POLL_INTERVAL);
        }

        let output = child.wait_with_output()?;
        stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        exit_code = output.status.code().map(i64::from).unwrap_or(-1);
        resource = ResourceUsage {
            elapsed_ms: started.elapsed().as_millis() as u64,
            peak_memory_bytes,
        };

        let combined = format!("{stdout}\n{stderr}");
        if request.policy.reject_unproven_stubs && combined.contains("declaration uses 'sorry'") {
            push_violation(
                &mut violations,
                SoundnessRule::UnprovenStub,
                "lean reported a declaration using 'sorry'".to_string(),
            );
        }
        match killed {
            Some(_) => uncertain = true,
            None if output.status.code().is_none() => {
                uncertain = true;
                push_violation(
                    &mut violations,
                    SoundnessRule::ToolchainFailure,
                    format!("lean terminated without an exit status: {}", output.status),
                );
            }
            None if !output.status.success() => match first_line_containing(&combined, "error:") {
                Some(line) => push_violation(
                    &mut violations,
                    SoundnessRule::ToolchainFailure,
                    format!("lean rejected the artifact: {line}"),
                ),
                None => {
                    uncertain = true;
                    push_violation(
                        &mut violations,
                        SoundnessRule::ToolchainFailure,
                        format!("lean exited with {} without diagnostics", output.status),
                    );
                }
            },
            None => {}
        }

        let status = if uncertain {
            VerificationStatus::Uncertain
        } else if violations.is_empty() {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Failed
        };
        let evidence = evidence_digest(&self.toolchain.version, exit_code, &stdout, &stderr);
        Ok(self.outcome(request, status, resource, violations, evidence))
    }

    fn outcome(
        &self,
        request: &VerifyRequest,
        status: VerificationStatus,
        resource: ResourceUsage,
        violations: Vec<SoundnessViolation>,
        evidence_digest: String,
    ) -> VerifyOutcome {
        VerifyOutcome {
            artifact_id: request.artifact_id.clone(),
            status,
            verifier_profile: self.profile(),
            resource,
            violations,
            evidence_digest,
        }
    }
}

/// Static soundness guards that run before (and independently of) the
/// toolchain: stub and axiom token scans of every Lean source, plus the
/// specification drift check against `merkle::prefixed_root("spec", files)`.
fn static_guards(request: &VerifyRequest, violations: &mut Vec<SoundnessViolation>) {
    for (path, content) in &request.sources {
        if !path.ends_with(".lean") {
            continue;
        }
        if request.policy.reject_unproven_stubs {
            for hit in scan::scan(content, scan::STUB_TOKENS) {
                push_violation(
                    violations,
                    SoundnessRule::UnprovenStub,
                    format!("{path}:{}: unproven stub `{}`", hit.line, hit.token),
                );
            }
        }
        if request.policy.reject_undeclared_axioms {
            for hit in scan::scan(content, &[scan::AXIOM_TOKEN]) {
                push_violation(
                    violations,
                    SoundnessRule::UndeclaredAxiom,
                    format!("{path}:{}: undeclared axiom declaration", hit.line),
                );
            }
        }
    }
    if request.policy.reject_specification_drift {
        let spec_root = merkle::prefixed_root(SPEC_PREFIX, {
            request
                .sources
                .iter()
                .map(|(path, content)| (path.as_str(), content.as_bytes()))
        });
        if spec_root.as_deref() != Some(request.specification_digest.as_str()) {
            push_violation(
                violations,
                SoundnessRule::SpecificationDrift,
                "specification digest does not match the spec/ bundle".to_string(),
            );
        }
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

fn first_line_containing(text: &str, needle: &str) -> Option<String> {
    text.lines()
        .find(|line| line.contains(needle))
        .map(str::trim)
        .map(|line| line.chars().take(protocol::MAX_SERVICE_METADATA).collect())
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

fn evidence_digest(version: &str, exit_code: i64, stdout: &str, stderr: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(EVIDENCE_DOMAIN);
    for field in [
        version.as_bytes(),
        exit_code.to_string().as_bytes(),
        stdout.as_bytes(),
        stderr.as_bytes(),
    ] {
        merkle::frame(&mut hasher, field);
    }
    merkle::hex(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use protocol::research::{
        ArtifactId, SoundnessPolicy, SoundnessRule, VerificationStatus, VerifierId, VerifyRequest,
    };

    use super::*;
    use crate::Toolchain;

    fn engine() -> LeanEngine {
        let toolchain = Toolchain::detect().expect("lean is installed via elan");
        LeanEngine::new(toolchain, VerifierId("verifier-lean".into()))
    }

    fn strict_policy() -> SoundnessPolicy {
        SoundnessPolicy {
            reject_unproven_stubs: true,
            reject_undeclared_axioms: true,
            reject_specification_drift: true,
            timeout_ms: 60_000,
            max_memory_bytes: 1 << 32,
        }
    }

    /// Build a request with correctly derived digests. `spec` holds the
    /// specification content placed at `spec/Spec.lean`.
    fn request(main: &str, spec: Option<&str>, policy: SoundnessPolicy) -> VerifyRequest {
        let mut sources = BTreeMap::new();
        sources.insert(ENTRY_POINT.to_string(), main.to_string());
        if let Some(spec) = spec {
            sources.insert(format!("{SPEC_PREFIX}/Spec.lean"), spec.to_string());
        }
        let file_refs = || {
            sources
                .iter()
                .map(|(path, content)| (path.as_str(), content.as_bytes()))
        };
        let content_digest = merkle::root(file_refs()).expect("non-empty bundle");
        let specification_digest = match merkle::prefixed_root(SPEC_PREFIX, file_refs()) {
            Some(root) => root,
            None => protocol::digest(b""),
        };
        VerifyRequest {
            artifact_id: ArtifactId("artifact-lean".into()),
            content_digest,
            specification_digest,
            sources,
            policy,
        }
    }

    fn has_rule(outcome: &VerifyOutcome, rule: SoundnessRule) -> bool {
        outcome
            .violations
            .iter()
            .any(|violation| violation.rule == rule)
    }

    #[test]
    fn valid_proof_verifies_with_deterministic_evidence() {
        let request = request(
            "theorem t : True := trivial\n",
            Some("def spec : Prop := True\n"),
            strict_policy(),
        );
        let engine = engine();
        let first = engine.verify(&request).expect("verification runs");
        assert_eq!(first.status, VerificationStatus::Verified);
        assert!(first.violations.is_empty());
        first
            .validate()
            .expect("outcome passes protocol validation");
        assert_eq!(first.verifier_profile, engine.profile());
        let second = engine.verify(&request).expect("verification runs");
        assert_eq!(first.evidence_digest, second.evidence_digest);
        assert_eq!(first.status, second.status);
    }

    #[test]
    fn sorry_fails_with_unproven_stub() {
        let request = request(
            "theorem t : True := sorry\n",
            Some("def spec : Prop := True\n"),
            strict_policy(),
        );
        let outcome = engine().verify(&request).expect("verification runs");
        assert_eq!(outcome.status, VerificationStatus::Failed);
        assert!(has_rule(&outcome, SoundnessRule::UnprovenStub));
        outcome.validate().expect("failed outcome stays consistent");
    }

    #[test]
    fn axiom_declaration_fails_with_undeclared_axiom() {
        let request = request(
            "axiom bad : False\ntheorem t : True := trivial\n",
            Some("def spec : Prop := True\n"),
            strict_policy(),
        );
        let outcome = engine().verify(&request).expect("verification runs");
        assert_eq!(outcome.status, VerificationStatus::Failed);
        assert!(has_rule(&outcome, SoundnessRule::UndeclaredAxiom));
    }

    #[test]
    fn wrong_specification_digest_fails_with_specification_drift() {
        let mut request = request(
            "theorem t : True := trivial\n",
            Some("def spec : Prop := True\n"),
            strict_policy(),
        );
        request.specification_digest = protocol::digest(b"another spec");
        let outcome = engine().verify(&request).expect("verification runs");
        assert_eq!(outcome.status, VerificationStatus::Failed);
        assert!(has_rule(&outcome, SoundnessRule::SpecificationDrift));
    }

    #[test]
    fn type_error_fails_with_toolchain_diagnostic() {
        let request = request(
            "theorem t : False := trivial\n",
            Some("def spec : Prop := True\n"),
            strict_policy(),
        );
        let outcome = engine().verify(&request).expect("verification runs");
        assert_eq!(outcome.status, VerificationStatus::Failed);
        let violation = outcome
            .violations
            .iter()
            .find(|violation| violation.rule == SoundnessRule::ToolchainFailure)
            .expect("toolchain failure recorded");
        assert!(
            violation.detail.contains("error:"),
            "detail: {}",
            violation.detail
        );
    }

    #[test]
    fn slow_elaboration_times_out_as_uncertain() {
        let mut policy = strict_policy();
        policy.timeout_ms = 1;
        let request = request(
            "#eval (List.range 3000000).foldl (fun acc x => acc + x) 0\n",
            Some("def spec : Prop := True\n"),
            policy,
        );
        let outcome = engine().verify(&request).expect("verification runs");
        assert_eq!(outcome.status, VerificationStatus::Uncertain);
        assert!(has_rule(&outcome, SoundnessRule::Timeout));
        outcome
            .validate()
            .expect("uncertain outcome stays consistent");
    }

    #[test]
    fn content_digest_mismatch_is_a_hard_error() {
        let mut request = request(
            "theorem t : True := trivial\n",
            Some("def spec : Prop := True\n"),
            strict_policy(),
        );
        request.content_digest = protocol::digest(b"tampered bundle");
        assert!(engine().verify(&request).is_err());
    }

    #[test]
    fn stubs_in_comments_and_strings_do_not_fail() {
        let main = concat!(
            "-- sorry in a line comment\n",
            "/- admit in a block comment -/\n",
            "/- outer /- nested sorryAx -/ still comment -/\n",
            "def msg : String := \"a sorry string\"\n",
            "theorem t : True := trivial\n",
        );
        let request = request(main, Some("def spec : Prop := True\n"), strict_policy());
        let outcome = engine().verify(&request).expect("verification runs");
        assert_eq!(
            outcome.status,
            VerificationStatus::Verified,
            "{:?}",
            outcome.violations
        );
        assert!(outcome.violations.is_empty());
    }

    #[test]
    fn missing_entry_point_is_a_hard_error() {
        let mut request = request("theorem t : True := trivial\n", None, strict_policy());
        request.sources.remove(ENTRY_POINT);
        request.sources.insert(
            "Other.lean".to_string(),
            "theorem u : True := trivial\n".to_string(),
        );
        request.content_digest = merkle::root(
            request
                .sources
                .iter()
                .map(|(path, content)| (path.as_str(), content.as_bytes())),
        )
        .expect("non-empty bundle");
        assert!(engine().verify(&request).is_err());
    }

    #[test]
    fn spawn_failure_is_uncertain() {
        let engine = LeanEngine::new(
            Toolchain {
                lean: std::path::PathBuf::from("/nonexistent/lean"),
                name: "lean".to_string(),
                version: "0.0.0".to_string(),
            },
            VerifierId("verifier-lean".into()),
        );
        let request = request(
            "theorem t : True := trivial\n",
            Some("def spec : Prop := True\n"),
            strict_policy(),
        );
        let outcome = engine.verify(&request).expect("verification runs");
        assert_eq!(outcome.status, VerificationStatus::Uncertain);
        assert!(has_rule(&outcome, SoundnessRule::ToolchainFailure));
        outcome
            .validate()
            .expect("uncertain outcome stays consistent");
    }
}
