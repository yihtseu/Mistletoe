//! A narrow, loopback-only MCP verifier. A deployment runs one process per key.
//! Only canonical decimal operands cross the model boundary.
use crate::{Error, Result, config, content, verification::Job};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use identity::Identity;
use protocol::{
    TrustBusinessBinding,
    research::{CheckKind, ResourceUsage, VerificationStatus, VerifierProfile, VerifyOutcome},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub listen: SocketAddr,
    pub binding: TrustBusinessBinding,
    pub profile: VerifierProfile,
    pub key_file: PathBuf,
    pub evidence_dir: PathBuf,
    pub bearer_file: PathBuf,
    pub model_endpoint: Option<String>,
}

struct Service {
    plan: Plan,
    key: Identity,
    bearer: String,
    reviewer: Option<(reqwest::Client, reqwest::Url)>,
    slots: Semaphore,
}

impl Plan {
    /// Validate all local configuration before accepting work.
    pub fn router(self) -> Result<Router> {
        if !self.listen.ip().is_loopback() {
            return Err(Error::Denied);
        }
        protocol::validate_digest(&self.binding.genesis)?;
        self.profile.validate()?;
        let reviewer = match (&self.profile.check, &self.model_endpoint) {
            (CheckKind::Reproduction, None) => None,
            (CheckKind::ModelReview { .. }, Some(endpoint)) => {
                let url = config::endpoint(endpoint)?;
                if !url
                    .host_str()
                    .and_then(|s| s.trim_matches(['[', ']']).parse::<IpAddr>().ok())
                    .is_some_and(|ip| ip.is_loopback())
                    || url.query().is_some()
                {
                    return Err(Error::Denied);
                }
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .map_err(Error::protocol)?;
                Some((client, url))
            }
            _ => return Err(Error::Denied),
        };
        config::private_dir(&self.evidence_dir)?;
        let service = Service {
            key: Identity::load(&self.key_file)?,
            bearer: format!("Bearer {}", config::secret(&self.bearer_file)?),
            reviewer,
            plan: self,
            slots: Semaphore::new(4),
        };
        Ok(Router::new()
            .route("/mcp", post(handler))
            .layer(DefaultBodyLimit::max(crate::MAX_REQUEST_BYTES))
            .with_state(Arc::new(service)))
    }
}

fn operands(job: &Job) -> Result<(u32, u32, u64)> {
    let files = &job.request.sources;
    if job.task != "sum" || files.len() != 2 || files.get("spec/operation") != Some(&job.task) {
        return Err(Error::Denied);
    }
    let data = files.get("numbers").ok_or(Error::Denied)?;
    let (left, right) = data.split_once(' ').ok_or(Error::Denied)?;
    let a = left.parse::<u32>().map_err(Error::protocol)?;
    let b = right.parse::<u32>().map_err(Error::protocol)?;
    let answer = job.result.parse::<u64>().map_err(Error::protocol)?;
    if &format!("{a} {b}") != data || answer.to_string() != job.result {
        return Err(Error::Denied);
    }
    Ok((a, b, answer))
}

fn peak_rss() -> Result<u64> {
    std::fs::read_to_string("/proc/self/status")?
        .lines()
        .find_map(|s| s.strip_prefix("VmHWM:"))
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse::<u64>().ok())
        .and_then(|kib| kib.checked_mul(1024))
        .ok_or(Error::Denied)
}

impl Service {
    async fn check(&self, job: Job) -> Result<Value> {
        let _slot = self.slots.try_acquire().map_err(|_| Error::Capacity)?;
        let start = Instant::now();
        let subject = job.subject()?;
        let (a, b, claimed) = operands(&job)?;
        let profile = &self.plan.profile;
        let (status, trace) = if let Some((client, url)) = &self.reviewer {
            let prompt = format!("Is {a} + {b} = {claimed}? Answer only YES or NO.");
            let request = json!({"model":profile.toolchain_name,"messages":[{"role":"user","content":prompt}],"temperature":0,"max_tokens":16});
            let mut response = client
                .post(url.clone())
                .json(&request)
                .timeout(Duration::from_millis(
                    job.request.policy.timeout_ms.min(120_000),
                ))
                .send()
                .await
                .map_err(Error::protocol)?
                .error_for_status()
                .map_err(Error::protocol)?;
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(Error::protocol)? {
                if bytes.len().saturating_add(chunk.len()) > protocol::MAX_FRAME {
                    return Err(Error::Capacity);
                }
                bytes.extend(chunk);
            }
            let reply: Value = serde_json::from_slice(&bytes).map_err(Error::protocol)?;
            if reply["model"] != profile.toolchain_name {
                return Err(Error::Denied);
            }
            let completion = &reply["choices"][0];
            let text = completion["message"]["content"]
                .as_str()
                .ok_or(Error::Denied)?;
            let verdict = match text
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase()
                .as_str()
            {
                "yes" => VerificationStatus::Verified,
                "no" => VerificationStatus::Failed,
                _ => VerificationStatus::Uncertain,
            };
            (verdict, json!({"request":request,"reply":reply}))
        } else {
            let expected = u64::from(a) + u64::from(b);
            let verdict = if expected == claimed {
                VerificationStatus::Verified
            } else {
                VerificationStatus::Failed
            };
            (
                verdict,
                json!({"left":a,"right":b,"sum":expected,"claimed":claimed}),
            )
        };
        let resource = ResourceUsage {
            elapsed_ms: start.elapsed().as_millis() as u64,
            peak_memory_bytes: peak_rss()?,
        };
        let bytes = serde_json::to_vec(&json!({
            "schema":"mistletoe.sum/v1",
            "profile":profile,
            "subject":subject,
            "content_digest":job.request.content_digest,
            "trace":trace,
            "status":status,
            "resource":resource
        }))
        .map_err(Error::protocol)?;
        let outcome = VerifyOutcome {
            artifact_id: job.request.artifact_id.clone(),
            verifier_profile: profile.clone(),
            status,
            resource,
            violations: Vec::new(),
            evidence_digest: protocol::digest(&bytes),
        };
        let receipt = job.sign(&self.plan.binding, &self.key, outcome)?;
        let store = self.plan.evidence_dir.clone();
        tokio::task::spawn_blocking(move || content::put_evidence(&store, &bytes))
            .await
            .map_err(Error::protocol)??;
        Ok(protocol::mcp_tool_result(
            serde_json::to_value(receipt).map_err(Error::protocol)?,
        ))
    }

    async fn call(&self, request: &Value) -> Result<Value> {
        match protocol::mcp_request_method(request)? {
            "initialize" => Ok(protocol::mcp_initialize(
                "mistletoe-sum",
                env!("CARGO_PKG_VERSION"),
            )),
            "ping" => Ok(json!({})),
            "tools/list" => {
                let schema =
                    serde_json::to_value(schemars::schema_for!(Job)).map_err(Error::protocol)?;
                let tool = protocol::mcp_tool(
                    "verify",
                    "Check a claimed integer sum and return a signed receipt",
                    schema,
                );
                Ok(json!({"tools":[tool]}))
            }
            "tools/call" => {
                let ("verify", args) = protocol::mcp_tool_call(request)? else {
                    return Err(Error::NotFound);
                };
                self.check(serde_json::from_value(args).map_err(Error::protocol)?)
                    .await
            }
            _ => Err(Error::NotFound),
        }
    }
}

async fn handler(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Response {
    if headers.get("Authorization").and_then(|s| s.to_str().ok()) != Some(&service.bearer) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if request["method"] == "notifications/initialized"
        && request.get("id").is_none()
        && protocol::validate_mcp_request(&request).is_ok()
    {
        return StatusCode::ACCEPTED.into_response();
    }
    let id = request["id"].clone();
    Json(match service.call(&request).await {
        Ok(result) => protocol::mcp_success(id, result),
        Err(_) => protocol::mcp_failure(id, -32000, "verification unavailable"),
    })
    .into_response()
}
