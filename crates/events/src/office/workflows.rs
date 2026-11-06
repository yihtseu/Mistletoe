//! General organization, consent, report, and document evidence models.
use super::activities::club_manager;
use super::files::FileStore;
use protocol::{Cid, Error, Result};
use serde::{Deserialize, Serialize};
use state::Context;
use std::collections::BTreeSet;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicReport {
    pub club: String,
    pub kind: ReportKind,
    pub period_start_ms: u64,
    pub period_end_ms: u64,
    pub version: u64,
    pub output: Cid,
    pub published_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PushCheckpoint {
    pub revision: u64,
    pub ciphertext: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Automation {
    pub worker: String,
    pub model: String,
    pub max_tokens: u32,
    pub timeout_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClubKind {
    Official,
    Independent,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SchoolProfile {
    pub kind: ClubKind,
    pub mua_requirements: Cid,
    pub mua_recipient: String,
    pub annual_requirements: Option<Cid>,
    pub annual_recipient: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct School {
    pub kind: ClubKind,
    pub participants: BTreeSet<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Consent {
    pub transcript: Option<Cid>,
    pub member: String,
    pub epoch: u64,
    pub document: Cid,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReportKind {
    MuaAnnual,
    ClubAnnualReview,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReportStatus {
    Generating,
    Draft,
    Published,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Report {
    pub club: String,
    pub creator: String,
    pub kind: ReportKind,
    pub period_start_ms: u64,
    pub period_end_ms: u64,
    pub recipient: String,
    pub requirements: Cid,
    pub evidence: Cid,
    pub output: Option<Cid>,
    pub status: ReportStatus,
    pub version: u64,
    pub worker: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Notice {
    pub event: String,
    pub task: String,
    pub member: String,
    pub due_ms: u64,
    pub acknowledged_ms: Option<u64>,
}

pub fn document_evidence(files: &FileStore, cid: &Cid) -> Result<serde_json::Value> {
    let bytes = files.read(cid)?;
    if let Some(mime) = protocol::llm_document_mime(&bytes) {
        return Ok(serde_json::json!({"cid":cid,"mime":mime,"requires_document_review":true}));
    }
    Ok(match String::from_utf8(bytes) {
        Ok(text) => serde_json::json!({"cid":cid,"text":text}),
        Err(_) => serde_json::json!({"cid":cid,"requires_document_review":true,"text":null}),
    })
}

pub fn consent_evidence(files: &FileStore, consent: &Consent) -> Result<serde_json::Value> {
    Ok(
        serde_json::json!({"original":document_evidence(files,&consent.document)?,"transcript":consent.transcript.as_ref().map(|cid|document_evidence(files,cid)).transpose()?}),
    )
}

impl Report {
    pub fn generated(&mut self, ctx: &Context<'_>, version: u64, output: Cid) -> Result<()> {
        if self.version != version
            || self.status != ReportStatus::Generating
            || ctx.member()?.0 != self.worker
        {
            return Err(Error::Denied);
        }
        self.output = Some(output);
        self.status = ReportStatus::Draft;
        Ok(())
    }
    /// The adapter verifies the document bytes before changing the report.
    pub fn revise(&mut self, ctx: &Context<'_>, document: Cid) -> Result<()> {
        if !club_manager(ctx, &self.club)
            || !matches!(self.status, ReportStatus::Draft | ReportStatus::Published)
        {
            return Err(Error::Denied);
        }
        self.output = Some(document);
        self.version = self.version.checked_add(1).ok_or(Error::Capacity)?;
        self.status = ReportStatus::Draft;
        Ok(())
    }
    /// The adapter verifies the published output before changing the report.
    pub fn publish(&mut self, ctx: &Context<'_>) -> Result<PublicReport> {
        if !club_manager(ctx, &self.club) || self.status != ReportStatus::Draft {
            return Err(Error::Denied);
        }
        let output = self.output.clone().ok_or(Error::Denied)?;
        self.status = ReportStatus::Published;
        Ok(PublicReport {
            club: self.club.clone(),
            kind: self.kind.clone(),
            period_start_ms: self.period_start_ms,
            period_end_ms: self.period_end_ms,
            version: self.version,
            output,
            published_ms: ctx.now_ms,
        })
    }
}
