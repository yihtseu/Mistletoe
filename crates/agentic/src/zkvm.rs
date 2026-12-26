//! A local Miden guest for the reference sum job. The verifier reconstructs
//! the entire public statement locally. Only proof bytes travel as evidence.
use crate::{Error, Result, verification::Job};
use miden_vm::{
    Assembler, DefaultHost, ExecutionClaim, ExecutionOptions, ExecutionProof, Program, Prover,
    StackInputs, StackOutputs, Verifier, ZERO, advice::AdviceInputs, prove_sync,
};
use protocol::{
    TrustBusinessBinding, digest,
    research::{
        CheckKind, SoundnessPolicy, VerificationReceipt, VerificationStatus, VerifierProfile,
    },
};
use serde::{Deserialize, Serialize};

const GUEST: &str = include_str!("sum.masm");
const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// SHA-256 of the reviewed assembly file including its final newline.
    pub guest_digest: String,
    pub soundness: SoundnessPolicy,
    pub min_security_bits: u32,
    pub max_proof_bytes: usize,
}

pub fn guest_digest() -> String {
    digest(GUEST.as_bytes())
}

impl Policy {
    fn statement(&self, job: &Job) -> Result<(Program, ExecutionClaim)> {
        job.subject()?;
        let request = &job.request;
        if self.guest_digest != guest_digest()
            || self.soundness != request.policy
            || !self.soundness.reject_unproven_stubs
            || !self.soundness.reject_undeclared_axioms
            || !self.soundness.reject_specification_drift
            || self.min_security_bits < 96
            || !(1..=MAX_BYTES).contains(&self.max_proof_bytes)
            || job.task != "sum"
            || request.sources.len() != 2
            || request.sources.get("spec/operation").map(String::as_str) != Some("sum")
        {
            return Err(Error::Denied);
        }
        let mut inputs = [ZERO; 16];
        let mut outputs = [ZERO; 9];
        let numbers = request.sources.get("numbers").ok_or(Error::Denied)?;
        if numbers.trim().is_empty() {
            return Err(Error::Denied);
        }
        for (i, value) in numbers.split_ascii_whitespace().enumerate() {
            *inputs[..8].get_mut(i).ok_or(Error::Capacity)? =
                value.parse::<u32>().map_err(Error::protocol)?.into();
        }
        let result = job.result.parse::<u32>().map_err(Error::protocol)?;
        if job.result != result.to_string() {
            return Err(Error::Denied);
        }
        outputs[0] = result.into();
        // Commit to the exact request (including artifact ID and source bytes)
        // and trusted policy even when two computations have identical operands.
        let commitment = digest(
            &serde_json::to_vec(&("mistletoe/miden/sum/v1", self, job)).map_err(Error::protocol)?,
        );
        for i in 0..8 {
            let word =
                u32::from_str_radix(&commitment[i * 8..i * 8 + 8], 16).map_err(Error::protocol)?;
            inputs[8 + i] = word.into();
            outputs[1 + i] = word.into();
        }
        let program = Assembler::default()
            .assemble_program("sum", GUEST)
            .map_err(Error::protocol)?
            .try_into_program()
            .map_err(Error::protocol)?;
        let claim = ExecutionClaim::from_program_info(
            program.to_info(),
            StackInputs::new(&inputs).map_err(Error::protocol)?,
            StackOutputs::new(&outputs).map_err(Error::protocol)?,
        );
        Ok((program, claim))
    }

    /// Run a bounded, fixed guest without advice or external effects.
    pub fn prove(&self, job: &Job) -> Result<Vec<u8>> {
        let (program, claim) = self.statement(job)?;
        let options = ExecutionOptions::new(Some(4096), 4096, 4096).map_err(Error::protocol)?;
        let (outputs, proof) = prove_sync(
            &Prover::new(),
            &program,
            *claim.stack_inputs(),
            AdviceInputs::default(),
            &mut DefaultHost::default(),
            options,
        )
        .map_err(Error::protocol)?;
        if &outputs != claim.stack_outputs() {
            return Err(Error::Conflict);
        }
        let bytes = proof.to_bytes();
        self.verify(job, &bytes)?;
        Ok(bytes)
    }

    /// Verify the pinned source and its exact proof evidence. Record inclusion
    /// is a separate check performed by verification::verify_export.
    pub fn verify_receipt(
        &self,
        job: &Job,
        binding: &TrustBusinessBinding,
        device: &str,
        profile: &VerifierProfile,
        receipt: &VerificationReceipt,
        evidence: &[u8],
    ) -> Result<()> {
        receipt.validate()?;
        if profile.check != CheckKind::FormalProof
            || &receipt.verifier_profile != profile
            || receipt.artifact_id != job.request.artifact_id
            || receipt.status != VerificationStatus::Verified
            || *receipt.subject != job.subject()?
            || evidence.len() > self.max_proof_bytes.min(MAX_BYTES)
            || receipt.evidence_digest != digest(evidence)
        {
            return Err(Error::Denied);
        }
        identity::verify_device_signature(
            device,
            &receipt.executor_public_key,
            &receipt.signing_bytes(binding, &job.request.content_digest)?,
            &receipt.executor_signature,
        )?;
        self.verify(job, evidence)
    }

    /// Reject deferred obligations, oversized transport and noncanonical encoding.
    pub fn verify(&self, job: &Job, bytes: &[u8]) -> Result<()> {
        if bytes.len() > self.max_proof_bytes.min(MAX_BYTES) {
            return Err(Error::Capacity);
        }
        let (_, claim) = self.statement(job)?;
        let proof = ExecutionProof::read_from_bytes(bytes).map_err(Error::protocol)?;
        if proof.has_precompiles() || proof.to_bytes() != bytes {
            return Err(Error::Denied);
        }
        let verified = Verifier::new()
            .with_min_conjectured_security_level_per_stark(self.min_security_bits)
            .verify(&claim, &proof)
            .map_err(Error::protocol)?;
        if !verified.is_complete() {
            return Err(Error::Denied);
        }
        Ok(())
    }
}
