//! Settle pre-funded, single-task completion permits against committed receipts.
use crate::{
    Error, Result,
    bridge::Bridge,
    config::{BridgeConfig, Manifest},
    contributions::Completion,
};
use federation::Identity;
use identity::trust::TrustState;
use journal::journal::{Command, Journal, SignedCommand, TrustHistory, TrustedCommand, now_ms};
use protocol::{
    LlmUsage,
    agentic::{TaskId, TaskState},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use state::{
    State,
    agentic::{ArchivedTask, Outcome},
    credits::{Action, Attempt, Credits, Permit, Status},
    governance,
};
use std::{
    collections::BTreeSet,
    future::Future,
    path::{Path, PathBuf},
    time::Duration,
};

/// Local, single-writer credit journal. Always use the latest reviewed manifest.
pub struct Book {
    ledger: Journal<Credits>,
    trust: TrustState,
    history: TrustHistory,
}

impl Book {
    pub fn open(path: &Path, manifest: Manifest, key: &Identity) -> Result<Self> {
        let trust = manifest.trust()?;
        let mut binding = manifest.binding();
        binding.namespace = "contributions".into();
        let ledger = Journal::<Credits>::open_with_namespace(
            path,
            State::new(binding.clone())?,
            manifest.genesis.namespace.clone(),
        )?;
        if !ledger.state().can_read(&key.peer_id().to_string(), &trust) {
            return Err(Error::Denied);
        }
        let mut history = TrustHistory {
            genesis: manifest.genesis,
            records: manifest.records,
        };
        if let Some(previous) = ledger.identity_checkpoint() {
            let count = usize::try_from(previous.sequence).map_err(Error::protocol)?;
            let mut prefix = TrustState::new(&history.genesis, &binding.genesis)?;
            for record in history.records.get(..count).ok_or(Error::Conflict)? {
                prefix.apply(record)?;
            }
            if prefix.checkpoint() != previous {
                return Err(Error::Conflict);
            }
            history.records.drain(..count);
        }
        Ok(Self {
            ledger,
            trust,
            history,
        })
    }

    pub fn state(&self) -> &State<Credits> {
        self.ledger.state()
    }

    pub fn submit(&mut self, key: &Identity, action: Action) -> Result<()> {
        let now = now_ms()?;
        let signed = SignedCommand::sign_with_namespace::<Credits>(
            key,
            TrustedCommand {
                genesis: self.ledger.genesis_hash().into(),
                previous: self.ledger.head()?,
                identity: self.trust.checkpoint().clone(),
                command: Command {
                    revision: self.state().revision,
                    expires_ms: now + crate::REQUEST_TTL_MS,
                    action: governance::Action::Domain(action),
                },
            },
            self.ledger.namespace(),
        )?;
        self.ledger
            .execute(signed, self.history.clone(), &self.trust, now)?;
        self.history.records.clear();
        Ok(())
    }
}

// A session ID already includes ledger and payer. This fixes the remaining
// component to one application and task, independent of retry or executor.
fn nonce(pin: &str, task: &str) -> Result<String> {
    protocol::validate_digest(task)?;
    Ok(protocol::digest(
        &serde_json::to_vec(&("mistletoe/completion/v1", pin, task)).map_err(Error::protocol)?,
    ))
}

pub fn completion_permit(
    manifest: &Manifest,
    task: String,
    payee: String,
    meter: String,
    units: u64,
    expires_ms: u64,
) -> Result<Permit> {
    Ok(Permit {
        nonce: nonce(&manifest.application_pin()?, &task)?,
        meter,
        payee,
        tasks: BTreeSet::from([task]),
        budget: units,
        expires_ms,
        per_token: 0,
        per_attempt: 0,
        per_completion: units,
    })
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementConfig {
    pub bridge: BridgeConfig,
    pub journal: PathBuf,
    pub sessions: Vec<String>,
    #[serde(default = "default_poll")]
    pub poll_ms: u64,
}

fn default_poll() -> u64 {
    5000
}

struct Pending {
    session: String,
    task: TaskId,
    expired: bool,
}

impl Book {
    fn pending(&self, sessions: &[String], pin: &str, actor: &str) -> Result<Vec<Pending>> {
        if !self.state().can_write(actor, &self.trust) {
            return Err(Error::Denied);
        }
        let now = now_ms()?;
        let mut queue = Vec::new();
        for id in sessions {
            let entry = self.state().domain.session(id).ok_or(Error::NotFound)?;
            let permit = &entry.permit;
            let task = permit.tasks.first().ok_or(Error::Denied)?;
            if permit.tasks.len() != 1
                || permit.nonce != nonce(pin, task)?
                || permit.meter != actor
                || permit.per_token != 0
                || permit.per_attempt != 0
                || permit.per_completion != permit.budget
            {
                return Err(Error::Denied);
            }
            if entry.status == Status::Open {
                queue.push(Pending {
                    session: id.clone(),
                    task: TaskId(task.clone()),
                    expired: permit.expires_ms <= now,
                });
            }
        }
        Ok(queue)
    }

    fn settle(&mut self, meter: &Identity, id: &str, evidence: &Completion) -> Result<()> {
        let entry = self.state().domain.session(id).ok_or(Error::NotFound)?;
        if !evidence.succeeded
            || evidence.owner != entry.payer
            || self.trust.member_for_device(&evidence.executor) != Some(entry.permit.payee.as_str())
            || !entry.permit.tasks.contains(&evidence.task.0)
            || !entry.attempts.is_empty()
        {
            return Err(Error::Denied);
        }
        // One billable delivery per task. Do not infer model tokens from tool units.
        let attempt = Attempt {
            task: evidence.task.0.clone(),
            number: 1,
            usage: LlmUsage {
                prompt_tokens: 0,
                completion_tokens: 0,
                total_tokens: 0,
            },
            result_digest: Some(evidence.receipt_digest.clone()),
        };
        let batch = entry.permit.sign_batch(
            &self.state().core.identity,
            &entry.payer,
            meter,
            vec![attempt],
        )?;
        self.submit(meter, batch)
    }
}

async fn poll(bridge: &Bridge, key: &Identity, cfg: &SettlementConfig) -> Result<()> {
    let pin = bridge.config.manifest.application_pin()?;
    let actor = key.peer_id().to_string();
    let (response, history) = bridge.snapshot().await?;
    let state = response.state.ok_or(Error::Denied)?;
    let mut manifest = bridge.config.manifest.clone();
    manifest.records = history.records;
    let pending = {
        let (path, ids, meter, manifest, pin) = (
            cfg.journal.clone(),
            cfg.sessions.clone(),
            key.clone(),
            manifest.clone(),
            pin.clone(),
        );
        tokio::task::spawn_blocking(move || {
            Book::open(&path, manifest, &meter)?.pending(&ids, &pin, &meter.peer_id().to_string())
        })
        .await
        .map_err(Error::protocol)??
    };
    let mut errors = 0;
    let mut ready = std::collections::BTreeMap::new();
    let mut expired = false;
    for item in &pending {
        if item.expired {
            expired = true;
            continue;
        }
        let jobs = &state.domain.agentic;
        let archived = if let Some(task) = jobs.tasks.get(&item.task) {
            if !matches!(task.state, TaskState::Succeeded { .. }) {
                continue;
            }
            ArchivedTask::try_from(task)?
        } else if let Some(task) = jobs.archived_tasks.get(&item.task) {
            if task.outcome != Outcome::Succeeded {
                continue;
            }
            task.clone()
        } else {
            continue;
        };
        match bridge.completion(&item.task).await {
            Ok(proof)
                if proof.task_digest == archived.task_digest
                    && proof.owner == archived.owner
                    && proof.succeeded
                    && proof.application_pin == pin
                    && proof.task == item.task =>
            {
                ready.insert(item.session.clone(), proof);
            }
            _ => {
                eprintln!("unverified completion for session {}", item.session);
                errors += 1;
            }
        }
    }
    let mut changed = 0;
    if expired || !ready.is_empty() {
        // No journal lock during network calls. Recheck sessions after reacquiring
        // it, so a competing process or a restart cannot submit a second charge.
        let (path, ids, meter) = (cfg.journal.clone(), cfg.sessions.clone(), key.clone());
        // A permission or device may have been revoked during evidence retrieval.
        // Refresh the verified identity history before signing any new charges.
        let (_, fresh) = bridge.snapshot().await?;
        manifest.records = fresh.records;
        (changed, errors) = tokio::task::spawn_blocking(move || -> Result<(usize, usize)> {
            let mut book = Book::open(&path, manifest, &meter)?;
            let mut changed = 0;
            for item in book.pending(&ids, &pin, &actor)? {
                if item.expired {
                    book.submit(
                        &meter,
                        Action::Expire {
                            session: item.session,
                        },
                    )?;
                } else if let Some(proof) = ready.get(&item.session) {
                    match book.settle(&meter, &item.session, proof) {
                        Ok(()) => {}
                        Err(Error::Denied) => {
                            eprintln!("ineligible settlement for session {}", item.session);
                            errors += 1;
                            continue;
                        }
                        Err(error) => return Err(error),
                    }
                } else {
                    continue;
                }
                changed += 1;
            }
            Ok((changed, errors))
        })
        .await
        .map_err(Error::protocol)??;
    }
    println!(
        "{}",
        json!({"open_at_scan":pending.len(),"updated":changed,"unverified":errors})
    );
    if errors != 0 {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Poll only explicitly approved sessions. No payer funds can be reserved here.
pub async fn run(cfg: SettlementConfig, once: bool, stop: impl Future<Output = ()>) -> Result<()> {
    if !(500..=300_000).contains(&cfg.poll_ms)
        || !(1..=32).contains(&cfg.sessions.len())
        || cfg.sessions.iter().collect::<BTreeSet<_>>().len() != cfg.sessions.len()
    {
        return Err(Error::protocol(
            "provide 1 to 32 distinct sessions and poll_ms from 500 to 300000",
        ));
    }
    for id in &cfg.sessions {
        protocol::validate_digest(id)?;
    }
    let key = Identity::load(&cfg.bridge.key_file)?;
    let bridge = Bridge::new(cfg.bridge.clone())?;
    if key.peer_id() != bridge.signer() {
        return Err(Error::Denied);
    }
    let interval = Duration::from_millis(cfg.poll_ms);
    let mut delay = interval;
    tokio::pin!(stop);
    loop {
        let result = poll(&bridge, &key, &cfg).await;
        if once {
            return result;
        }
        if let Err(error) = result {
            delay = (delay * 2).min(Duration::from_secs(300));
            eprintln!(
                "settlement paused ({:?}), retrying in {} ms",
                error.failure().code,
                delay.as_millis()
            );
        } else {
            delay = interval;
        }
        tokio::select! {
            _ = &mut stop => return Ok(()),
            _ = tokio::time::sleep(delay) => {}
        }
    }
}
