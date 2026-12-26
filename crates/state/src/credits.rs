//! A credit ledger is one journal domain. A balance is local to its full
//! business binding and member. Reserve and export require the owner's signed
//! journal command. Relays may submit signed meter batches and clearing orders.
//!
//! Clearing assumes an explicitly trusted source signer. Sign only exports
//! read from committed state. The destination caps cumulative exposure to that
//! signer. A lost acknowledgement leaves the same order available for retry,
//! never a unilateral refund that could duplicate an imported balance.
use crate::{Context, Domain, Error, Result};
use identity::{Identity, verify_device_signature};
use protocol::{LlmUsage, TrustBusinessBinding, digest, validate_digest, validate_identifier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_BATCH: usize = 32;
const MAX_TASKS: usize = 256;
const MAX_ATTEMPTS: usize = 16;
const MAX_SESSION_MS: u64 = 86_400_000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Credits;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    authority: Option<String>,
    supply: u64,
    balances: BTreeMap<String, u64>,
    sessions: BTreeMap<String, Session>,
    sources: BTreeMap<String, Source>,
    exports: BTreeMap<String, Transfer>,
    imports: BTreeMap<String, String>,
}

/// The payer chooses a metering device, named work and integer credit rates.
/// The meter can report offline work only against this pre-funded reservation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permit {
    pub nonce: String,
    pub payee: String,
    pub meter: String,
    pub tasks: BTreeSet<String>,
    pub budget: u64,
    pub expires_ms: u64,
    pub per_token: u64,
    pub per_attempt: u64,
    pub per_completion: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    pub task: String,
    /// Consecutive within a task, starting at one.
    pub number: u16,
    pub usage: LlmUsage,
    /// A delivered result earns the completion fee regardless of verdict.
    pub result_digest: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Open,
    Frozen,
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub payer: String,
    pub permit: Permit,
    pub status: Status,
    pub paid: u64,
    pub attempts: BTreeMap<String, Vec<Attempt>>,
}

impl Session {
    pub fn reserved(&self) -> u64 {
        if self.status == Status::Closed {
            0
        } else {
            self.permit.budget - self.paid
        }
    }

    fn record(&mut self, item: Attempt, allowed: bool) -> Result<()> {
        let Some(index) = usize::from(item.number).checked_sub(1) else {
            return Err(Error::Denied);
        };
        if !self.permit.tasks.contains(&item.task) || index >= MAX_ATTEMPTS {
            return Err(Error::Denied);
        }
        let history = self.attempts.entry(item.task.clone()).or_default();
        if let Some(old) = history.get(index) {
            return if old == &item {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        if self.status != Status::Open
            || !allowed
            || index != history.len()
            || history.last().is_some_and(|x| x.result_digest.is_some())
        {
            return Err(Error::Denied);
        }
        let usage = &item.usage;
        if usage.prompt_tokens.checked_add(usage.completion_tokens) != Some(usage.total_tokens) {
            return Err(Error::Denied);
        }
        let bonus = if let Some(result) = &item.result_digest {
            validate_digest(result)?;
            self.permit.per_completion
        } else {
            0
        };
        self.paid = usage
            .total_tokens
            .checked_mul(self.permit.per_token)
            .and_then(|v| v.checked_add(self.permit.per_attempt))
            .and_then(|v| v.checked_add(bonus))
            .and_then(|v| v.checked_add(self.paid))
            .ok_or(Error::Capacity)?;
        if self.paid > self.permit.budget {
            return Err(Error::Denied);
        }
        history.push(item);
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed<T> {
    pub value: T,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl<T: Serialize> Signed<T> {
    fn sign(value: T, key: &Identity, scope: impl Serialize) -> Result<Self> {
        let signature = key.sign(&encode(&(scope, &value))?)?;
        Ok(Self {
            value,
            public_key: key.public_key().to_bytes(),
            signature,
        })
    }
    fn verify(&self, device: &str, scope: impl Serialize) -> Result<()> {
        verify_device_signature(
            device,
            &self.public_key,
            &encode(&(scope, &self.value))?,
            &self.signature,
        )
    }
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(Error::protocol)
}

pub fn authority(binding: &TrustBusinessBinding) -> Result<String> {
    Ok(digest(&encode(&("mistletoe/credits/v1", binding))?))
}

fn operation(ledger: &str, payer: &str, nonce: &str) -> Result<String> {
    validate_identifier(nonce)?;
    Ok(digest(&encode(&(ledger, payer, nonce))?))
}

fn meter_scope<'a>(ledger: &'a str, payer: &'a str, permit: &'a Permit) -> impl Serialize + 'a {
    ("mistletoe/meter/v1", ledger, payer, permit)
}

impl Permit {
    pub fn id(&self, binding: &TrustBusinessBinding, payer: &str) -> Result<String> {
        operation(&authority(binding)?, payer, &self.nonce)
    }

    pub fn sign_batch(
        &self,
        binding: &TrustBusinessBinding,
        payer: &str,
        meter: &Identity,
        attempts: Vec<Attempt>,
    ) -> Result<Action> {
        let ledger = authority(binding)?;
        Ok(Action::Settle {
            session: operation(&ledger, payer, &self.nonce)?,
            batch: Signed::sign(attempts, meter, meter_scope(&ledger, payer, self))?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Source {
    signer: String,
    limit: u64,
    imported: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transfer {
    pub source: String,
    pub payer: String,
    pub nonce: String,
    pub destination: String,
    pub recipient: String,
    pub amount: u64,
}

impl Transfer {
    pub fn id(&self) -> Result<String> {
        operation(&self.source, &self.payer, &self.nonce)
    }
}

const CLEARING: &str = "mistletoe/clearing/v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Initialize {
        balances: BTreeMap<String, u64>,
    },
    Reserve {
        permit: Permit,
    },
    Settle {
        session: String,
        batch: Signed<Vec<Attempt>>,
    },
    Freeze {
        session: String,
    },
    /// Admin adjudication pays accepted attempts and refunds the remainder.
    Resolve {
        session: String,
        batch: Option<Signed<Vec<Attempt>>>,
    },
    Expire {
        session: String,
    },
    /// Limit applies across signer rotations. Zero disables future imports.
    TrustSource {
        source: String,
        signer: String,
        limit: u64,
    },
    Export {
        transfer: Transfer,
    },
    Import {
        order: Signed<Transfer>,
    },
}

impl Ledger {
    /// Includes reserved funds. Excludes outstanding exports.
    pub fn supply(&self) -> u64 {
        self.supply
    }
    pub fn balance(&self, member: &str) -> u64 {
        self.balances.get(member).copied().unwrap_or(0)
    }
    pub fn session(&self, id: &str) -> Option<&Session> {
        self.sessions.get(id)
    }
    pub fn sign_export(&self, id: &str, signer: &Identity) -> Result<Action> {
        let transfer = self.exports.get(id).ok_or(Error::NotFound)?;
        Ok(Action::Import {
            order: Signed::sign(transfer.clone(), signer, CLEARING)?,
        })
    }

    fn debit(&mut self, payer: &str, amount: u64) -> Result<()> {
        let remaining = self
            .balance(payer)
            .checked_sub(amount)
            .ok_or(Error::Denied)?;
        self.balances.insert(payer.into(), remaining);
        Ok(())
    }

    fn import(&mut self, ctx: &Context<'_>, ledger: &str, order: Signed<Transfer>) -> Result<()> {
        let t = &order.value;
        let id = t.id()?;
        let source = self.sources.get(&t.source).ok_or(Error::Denied)?;
        order.verify(&source.signer, CLEARING)?;
        let hash = digest(&encode(t)?);
        if let Some(imported) = self.imports.get(&id) {
            return if imported == &hash {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        validate_identifier(&t.payer)?;
        if t.destination != ledger || t.amount == 0 || !ctx.core.members.contains_key(&t.recipient)
        {
            return Err(Error::Denied);
        }
        let balance = self
            .balance(&t.recipient)
            .checked_add(t.amount)
            .ok_or(Error::Capacity)?;
        let supply = self.supply.checked_add(t.amount).ok_or(Error::Capacity)?;
        let source = self.sources.get_mut(&t.source).ok_or(Error::Denied)?;
        source.imported = source
            .imported
            .checked_add(t.amount)
            .filter(|v| *v <= source.limit)
            .ok_or(Error::Denied)?;
        self.supply = supply;
        self.balances.insert(t.recipient.clone(), balance);
        self.imports.insert(id, hash);
        Ok(())
    }

    fn settle(
        &mut self,
        ctx: &Context<'_>,
        ledger: &str,
        id: String,
        batch: Option<Signed<Vec<Attempt>>>,
        resolve: bool,
    ) -> Result<()> {
        // Stage one bounded session. A bad final item must not consume any funds.
        let mut session = self.sessions.get(&id).ok_or(Error::NotFound)?.clone();
        let before = session.paid;
        if resolve {
            if !ctx.core.admins.contains(ctx.actor) || session.status != Status::Frozen {
                return Err(Error::Denied);
            }
            session.status = Status::Open;
        }
        if let Some(batch) = batch {
            if batch.value.is_empty() || batch.value.len() > MAX_BATCH {
                return Err(Error::Capacity);
            }
            let meter = &session.permit.meter;
            if !ctx.core.members.values().any(|m| m.owns(meter)) {
                return Err(Error::Denied);
            }
            batch.verify(meter, meter_scope(ledger, &session.payer, &session.permit))?;
            for attempt in batch.value {
                // Adjudication can finish a frozen claim after its deadline.
                session.record(attempt, resolve || ctx.now_ms < session.permit.expires_ms)?;
            }
        } else if !resolve
            && (session.status == Status::Frozen || ctx.now_ms < session.permit.expires_ms)
        {
            return Err(Error::Denied);
        }
        let payee = &session.permit.payee;
        let payment = self
            .balance(payee)
            .checked_add(session.paid - before)
            .ok_or(Error::Capacity)?;
        let complete = session.permit.tasks.iter().all(|task| {
            session
                .attempts
                .get(task)
                .and_then(|history| history.last())
                .is_some_and(|a| a.result_digest.is_some())
        });
        if resolve
            || complete
            || ctx.now_ms >= session.permit.expires_ms && session.status == Status::Open
        {
            let refund = self
                .balance(&session.payer)
                .checked_add(session.reserved())
                .ok_or(Error::Capacity)?;
            self.balances.insert(session.payer.clone(), refund);
            session.status = Status::Closed;
        }
        self.balances.insert(payee.clone(), payment);
        self.sessions.insert(id, session);
        Ok(())
    }
}

impl Domain for Credits {
    type State = Ledger;
    type Action = Action;

    fn transition(state: &mut Ledger, ctx: &Context<'_>, action: Action) -> Result<()> {
        let ledger = authority(ctx.core.binding)?;
        let admin = ctx.core.admins.contains(ctx.actor);
        if let Action::Initialize { balances } = action {
            if state.authority.is_some()
                || !admin
                || balances.keys().any(|m| !ctx.core.members.contains_key(m))
            {
                return Err(Error::Denied);
            }
            state.supply = balances
                .values()
                .try_fold(0u64, |sum, x| sum.checked_add(*x))
                .ok_or(Error::Capacity)?;
            state.authority = Some(ledger);
            state.balances = balances;
            return Ok(());
        }
        if state.authority.as_ref() != Some(&ledger) {
            return Err(Error::Denied);
        }
        match action {
            Action::Reserve { permit } => {
                let payer = ctx.member()?.0;
                let id = operation(&ledger, payer, &permit.nonce)?;
                if let Some(existing) = state.sessions.get(&id) {
                    return if existing.permit == permit {
                        Ok(())
                    } else {
                        Err(Error::Conflict)
                    };
                }
                if permit.payee == payer
                    || !ctx.core.members.contains_key(&permit.payee)
                    || !ctx.core.members.values().any(|m| m.owns(&permit.meter))
                    || permit.tasks.is_empty()
                    || permit.tasks.len() > MAX_TASKS
                    || permit.budget == 0
                    || permit.expires_ms <= ctx.now_ms
                    || permit.expires_ms - ctx.now_ms > MAX_SESSION_MS
                {
                    return Err(Error::Denied);
                }
                for task in &permit.tasks {
                    validate_identifier(task)?;
                }
                state.debit(payer, permit.budget)?;
                state.sessions.insert(
                    id,
                    Session {
                        payer: payer.into(),
                        permit,
                        status: Status::Open,
                        paid: 0,
                        attempts: BTreeMap::new(),
                    },
                );
            }
            Action::Settle { session, batch } => {
                return state.settle(ctx, &ledger, session, Some(batch), false);
            }
            Action::Resolve { session, batch } => {
                return state.settle(ctx, &ledger, session, batch, true);
            }
            Action::Expire { session } => return state.settle(ctx, &ledger, session, None, false),
            Action::Freeze { session } => {
                let current = state.sessions.get_mut(&session).ok_or(Error::NotFound)?;
                if current.status == Status::Closed
                    || ctx.now_ms >= current.permit.expires_ms
                    || !admin
                        && ctx.member()?.0 != current.payer
                        && ctx.member()?.0 != current.permit.payee
                {
                    return Err(Error::Denied);
                }
                current.status = Status::Frozen;
            }
            Action::TrustSource {
                source,
                signer,
                limit,
            } if admin => {
                validate_digest(&source)?;
                validate_identifier(&signer)?;
                if source == ledger {
                    return Err(Error::Denied);
                }
                let imported = state.sources.get(&source).map_or(0, |s| s.imported);
                state.sources.insert(
                    source,
                    Source {
                        signer,
                        imported,
                        limit,
                    },
                );
            }
            Action::Export { transfer } => {
                let id = transfer.id()?;
                if transfer.source != ledger
                    || transfer.payer != ctx.member()?.0
                    || transfer.destination == ledger
                    || transfer.amount == 0
                {
                    return Err(Error::Denied);
                }
                validate_digest(&transfer.destination)?;
                validate_identifier(&transfer.recipient)?;
                if let Some(old) = state.exports.get(&id) {
                    return if old == &transfer {
                        Ok(())
                    } else {
                        Err(Error::Conflict)
                    };
                }
                state.debit(&transfer.payer, transfer.amount)?;
                state.supply -= transfer.amount;
                state.exports.insert(id, transfer);
            }
            Action::Import { order } => return state.import(ctx, &ledger, order),
            _ => return Err(Error::Denied),
        }
        Ok(())
    }
}
