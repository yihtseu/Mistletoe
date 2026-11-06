//! General point balances and signed AI spending budgets, without player accounting.
use protocol::{AiAllowance, Cid, Error, PointAccount, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BudgetAuthorization {
    pub account: PointAccount,
    pub epoch: u64,
    pub remaining_points: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiDocument {
    pub member: String,
    pub worker: String,
    pub output: Cid,
    pub created_ms: u64,
}

pub fn balance(balances: &BTreeMap<String, BTreeMap<String, u64>>, account: &PointAccount) -> u64 {
    balances
        .get(&account.club)
        .and_then(|m| m.get(&account.member))
        .copied()
        .unwrap_or(0)
}
pub fn debit(
    balances: &mut BTreeMap<String, BTreeMap<String, u64>>,
    account: &PointAccount,
    amount: u64,
) -> Result<()> {
    let value = balance(balances, account)
        .checked_sub(amount)
        .ok_or(Error::Denied)?;
    balances
        .entry(account.club.clone())
        .or_default()
        .insert(account.member.clone(), value);
    Ok(())
}
pub fn credit(
    balances: &mut BTreeMap<String, BTreeMap<String, u64>>,
    account: &PointAccount,
    amount: u64,
) -> Result<()> {
    let value = balance(balances, account)
        .checked_add(amount)
        .ok_or(Error::Capacity)?;
    balances
        .entry(account.club.clone())
        .or_default()
        .insert(account.member.clone(), value);
    Ok(())
}
pub fn workflow_payer(
    allowances: &BTreeMap<String, BudgetAuthorization>,
    scope: String,
) -> Result<(PointAccount, AiAllowance)> {
    let budget = allowances
        .get(&scope)
        .filter(|b| b.remaining_points > 0)
        .ok_or(Error::Denied)?;
    Ok((
        budget.account.clone(),
        AiAllowance {
            scope,
            epoch: budget.epoch,
        },
    ))
}
pub fn debit_allowance(
    allowances: &mut BTreeMap<String, BudgetAuthorization>,
    account: &PointAccount,
    allowance: &AiAllowance,
    amount: u64,
) -> Result<()> {
    let budget = allowances.get_mut(&allowance.scope).ok_or(Error::Denied)?;
    if budget.epoch != allowance.epoch || &budget.account != account {
        return Err(Error::Denied);
    }
    budget.remaining_points = budget
        .remaining_points
        .checked_sub(amount)
        .ok_or(Error::Denied)?;
    Ok(())
}
pub fn refund_allowance(
    allowances: &mut BTreeMap<String, BudgetAuthorization>,
    account: &PointAccount,
    allowance: &AiAllowance,
    amount: u64,
) -> Result<()> {
    // Replacing or revoking a consent never restores an older spending authorization.
    if let Some(budget) = allowances.get_mut(&allowance.scope)
        && budget.epoch == allowance.epoch
        && &budget.account == account
    {
        budget.remaining_points = budget
            .remaining_points
            .checked_add(amount)
            .ok_or(Error::Capacity)?;
    }
    Ok(())
}
