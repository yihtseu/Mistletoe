#![cfg(feature = "zkvm")]
use agentic::{
    Error, Result, content,
    verification::Job,
    zkvm::{Policy, guest_digest},
};
fn fixture() -> Result<(Job, Policy)> {
    Ok((
        serde_json::from_str(include_str!("../examples/sum/job.json")).map_err(Error::protocol)?,
        serde_json::from_str(include_str!("../examples/sum/policy.json"))
            .map_err(Error::protocol)?,
    ))
}
#[test]
fn guest_proof_survives_storage_and_rejects_changed_claims() -> Result<()> {
    let (job, policy) = fixture()?;
    assert_eq!(guest_digest(), policy.guest_digest);
    let bytes = policy.prove(&job)?;
    let store = tempfile::tempdir()?;
    let id = content::put_evidence(store.path(), &bytes)?;
    println!(
        "guest={} proof_bytes={} evidence={id}",
        policy.guest_digest,
        bytes.len()
    );
    policy.verify(&job, &content::evidence(store.path(), &id)?)?;

    use protocol::{TrustBusinessBinding, digest, research::*};
    let key = identity::Identity::generate();
    let device = key.peer_id().to_string();
    let binding = TrustBusinessBinding {
        genesis: digest(b"test"),
        namespace: "governance".into(),
        audience: device.clone(),
        service: "agentic".into(),
        club: "operators".into(),
    };
    let profile = VerifierProfile {
        organization: "lab".into(),
        check: CheckKind::FormalProof,
        verifier_id: VerifierId(device.clone()),
        toolchain_name: "miden-vm".into(),
        toolchain_version: "0.36.7".into(),
        environment_digest: digest(b"test-host"),
    };
    let mut receipt = job.sign(
        &binding,
        &key,
        VerifyOutcome {
            artifact_id: job.request.artifact_id.clone(),
            status: VerificationStatus::Verified,
            verifier_profile: profile.clone(),
            resource: ResourceUsage {
                elapsed_ms: 1,
                peak_memory_bytes: 1,
            },
            violations: vec![],
            evidence_digest: id,
        },
    )?;
    policy.verify_receipt(&job, &binding, &device, &profile, &receipt, &bytes)?;
    receipt.executor_signature[0] ^= 1;
    assert!(
        policy
            .verify_receipt(&job, &binding, &device, &profile, &receipt, &bytes)
            .is_err()
    );

    let mut wrong = job.clone();
    wrong.result = "13".into();
    assert!(policy.verify(&wrong, &bytes).is_err());
    let mut other = job.clone();
    other.request.artifact_id.0 = "another".into();
    assert!(policy.verify(&other, &bytes).is_err());
    let mut changed = policy.clone();
    changed.guest_digest = protocol::digest(b"other guest");
    assert!(changed.verify(&job, &bytes).is_err());
    let mut changed = policy.clone();
    changed.soundness.timeout_ms += 1;
    assert!(changed.verify(&job, &bytes).is_err());
    changed = policy.clone();
    changed.max_proof_bytes = bytes.len() - 1;
    assert!(matches!(changed.verify(&job, &bytes), Err(Error::Capacity)));
    assert!(policy.verify(&job, &bytes[..bytes.len() / 2]).is_err());
    let mut altered = bytes.clone();
    altered.push(0);
    assert!(policy.verify(&job, &altered).is_err());
    altered.pop();
    let offset = altered.len() / 2;
    altered[offset] ^= 1;
    assert!(policy.verify(&job, &altered).is_err());
    Ok(())
}
#[test]
fn invalid_policy_or_bundle_fails_before_proving() -> Result<()> {
    let (mut job, mut policy) = fixture()?;
    policy.min_security_bits = 0;
    assert!(policy.prove(&job).is_err());
    policy.min_security_bits = 96;
    job.request.sources.insert("numbers".into(), "4 8".into());
    assert!(policy.prove(&job).is_err());
    Ok(())
}
