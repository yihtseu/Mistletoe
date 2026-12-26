//! Dispatch read-only verification jobs to independently pinned MCP services.
//! The original task and result are data. No execution capability is forwarded.
use crate::{Domains, Error, Result, config, wire};
use identity::{Identity, PublicKey};
use protocol::{
    TrustBusinessBinding, digest,
    research::{
        CheckKind, VerificationReceipt, VerificationStatus, VerificationSubject, VerifierProfile,
        VerifyOutcome, VerifyRequest,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::BTreeSet, time::Duration};
use tokio::{task::JoinSet, time::timeout};

const MAX_CHECKS: usize = 8;

#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub request: VerifyRequest,
    /// Portable task description without credentials.
    pub task: String,
    pub result: String,
}

impl Job {
    pub fn subject(&self) -> Result<VerificationSubject> {
        if self.task.is_empty()
            || self.task.len().saturating_add(self.result.len()) > crate::MAX_REQUEST_BYTES
        {
            return Err(Error::Denied);
        }
        self.request
            .subject(self.task.as_bytes(), self.result.as_bytes())
    }

    /// Called on the verifier, using its own local domain and signing key.
    pub fn sign(
        &self,
        binding: &TrustBusinessBinding,
        key: &Identity,
        outcome: VerifyOutcome,
    ) -> Result<VerificationReceipt> {
        outcome.validate()?;
        if outcome.artifact_id != self.request.artifact_id
            || (outcome.status != VerificationStatus::Uncertain
                && (outcome.resource.elapsed_ms > self.request.policy.timeout_ms
                    || outcome.resource.peak_memory_bytes > self.request.policy.max_memory_bytes))
        {
            return Err(Error::Denied);
        }
        let mut receipt = VerificationReceipt {
            subject: Box::new(self.subject()?),
            artifact_id: outcome.artifact_id,
            verifier_profile: outcome.verifier_profile,
            status: outcome.status,
            evidence_digest: outcome.evidence_digest,
            executor_public_key: key.public_key().to_bytes(),
            executor_signature: Vec::new(),
        };
        receipt.executor_signature =
            key.sign(&receipt.signing_bytes(binding, &self.request.content_digest)?)?;
        receipt.validate()?;
        Ok(receipt)
    }
}

/// Endpoint, device, metadata and maximum charge are local configuration.
/// An upstream cannot supply its own independence or billing parameters.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// Optional credential for the verifier service, never the task owner.
    pub bearer_file: Option<std::path::PathBuf>,
    pub endpoint: String,
    pub device: String,
    pub profile: VerifierProfile,
    pub units: u64,
}

#[derive(Debug)]
pub struct Report {
    /// Results in configured order, including individual transport failures.
    pub checks: Vec<Result<VerificationReceipt>>,
    pub reserved_units: u64,
    pub verdict: VerificationStatus,
}

async fn check(
    client: reqwest::Client,
    body: reqwest::Request,
    id: serde_json::Value,
) -> Result<VerificationReceipt> {
    let response = client.execute(body).await.map_err(Error::protocol)?;
    let mut result = wire::response(response, &id).await?;
    if !result["content"].is_array() || result["isError"] == true {
        return Err(Error::Denied);
    }
    serde_json::from_value(result["structuredContent"].take()).map_err(Error::protocol)
}

/// Preflight the entire batch before sending any request. Every requested
/// check is mandatory. A failed transport, timeout or disagreement escalates.
pub async fn dispatch(
    binding: &TrustBusinessBinding,
    job: &Job,
    sources: &[Source],
    max_units: u64,
    max_time: Duration,
) -> Result<Report> {
    if !(state::research::RECEIPT_QUORUM..=MAX_CHECKS).contains(&sources.len())
        || max_time.is_zero()
    {
        return Err(Error::Capacity);
    }
    let subject = job.subject()?;
    let client = config::http_client()?;
    let mut endpoints = BTreeSet::new();
    let mut reserved_units = 0u64;
    let mut calls = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        source.profile.validate()?;
        source
            .device
            .parse::<identity::PeerId>()
            .map_err(Error::protocol)?;
        let url = config::endpoint(&source.endpoint)?;
        if !endpoints.insert(url.to_string())
            || sources[..index].iter().any(|other| {
                other.device == source.device || !source.profile.independent_of(&other.profile)
            })
        {
            return Err(Error::Conflict);
        }
        reserved_units = reserved_units
            .checked_add(source.units)
            .filter(|sum| *sum <= max_units)
            .ok_or(Error::Capacity)?;
        let id = json!(digest(
            &serde_json::to_vec(&(
                binding,
                &job.request.artifact_id,
                &job.request.content_digest,
                &subject,
                &source.profile
            ))
            .map_err(Error::protocol)?
        ));
        let request = protocol::mcp_request(
            id.clone(),
            "tools/call",
            json!({"name":"verify","arguments":job,"_meta":{"operation_id":id}}),
        );
        let mut call = client.post(url);
        if let Some(path) = &source.bearer_file {
            call = call.bearer_auth(config::secret(path)?);
        }
        let body = call
            .header("Accept", "application/json, text/event-stream")
            .json(&request)
            .build()
            .map_err(Error::protocol)?;
        calls.push((body, id));
    }
    let limit = max_time.min(Duration::from_millis(job.request.policy.timeout_ms));
    let mut jobs = JoinSet::new();
    let mut checks = Vec::new();
    for (index, (body, id)) in calls.into_iter().enumerate() {
        let client = client.clone();
        checks.push(Err(Error::Timeout));
        jobs.spawn(async move {
            let result = check(client, body, id).await;
            (index, result)
        });
    }
    let _ = timeout(limit, async {
        while let Some(Ok((index, result))) = jobs.join_next().await {
            let source = &sources[index];
            checks[index] = result.and_then(|receipt| {
                receipt.validate()?;
                if receipt.verifier_profile != source.profile
                    || *receipt.subject != subject
                    || receipt.artifact_id != job.request.artifact_id
                {
                    return Err(Error::Denied);
                }
                identity::verify_device_signature(
                    &source.device,
                    &receipt.executor_public_key,
                    &receipt.signing_bytes(binding, &job.request.content_digest)?,
                    &receipt.executor_signature,
                )?;
                Ok(receipt)
            });
        }
    })
    .await;
    jobs.abort_all();
    let mut evidence = BTreeSet::new();
    let mut verdict = VerificationStatus::Uncertain;
    if let Some(Ok(first)) = checks.first()
        && checks.iter().all(|check| {
            check.as_ref().is_ok_and(|receipt| {
                receipt.status == first.status && evidence.insert(&receipt.evidence_digest)
            })
        })
        && sources
            .iter()
            .any(|source| !matches!(source.profile.check, CheckKind::ModelReview { .. }))
    {
        verdict = first.status;
    }
    Ok(Report {
        checks,
        reserved_units,
        verdict,
    })
}

/// Recheck the exported record against a full snapshot and its state hash,
/// obtained separately from a trusted authority. Bundle metadata does not
/// establish trust. Load each evidence blob by digest outside consensus.
pub fn verify_export(
    state: &state::State<Domains>,
    trusted_state_hash: &str,
    job: &Job,
    bundle: &serde_json::Value,
    mut evidence: impl FnMut(&str) -> Result<Vec<u8>>,
) -> Result<()> {
    let record = state
        .domain
        .research
        .artifacts
        .get(&job.request.artifact_id)
        .ok_or(Error::NotFound)?;
    if record.artifact.content_digest != job.request.content_digest
        || record.receipts.is_empty()
        || bundle["schema"] != "mistletoe.receipt-bundle/v2"
        || bundle["artifact_id"] != job.request.artifact_id.0
        || bundle["revision"] != state.revision
        || bundle["binding"]
            != serde_json::to_value(&state.core.identity).map_err(Error::protocol)?
        || bundle["record"] != serde_json::to_value(record).map_err(Error::protocol)?
        || bundle["snapshot_proof"]["state_hash"] != trusted_state_hash
        || digest(&serde_json::to_vec(state).map_err(Error::protocol)?) != trusted_state_hash
    {
        return Err(Error::Denied);
    }
    let subject = job.subject()?;
    for (verifier, receipt) in &record.receipts {
        receipt.validate()?;
        let key = PublicKey::from_bytes(&receipt.executor_public_key)?;
        if &receipt.verifier_profile.verifier_id != verifier
            || receipt.artifact_id != job.request.artifact_id
            || *receipt.subject != subject
            || !key.verify(
                &receipt.signing_bytes(&state.core.identity, &job.request.content_digest)?,
                &receipt.executor_signature,
            )
            || digest(&evidence(&receipt.evidence_digest)?) != receipt.evidence_digest
        {
            return Err(Error::Denied);
        }
    }
    Ok(())
}
