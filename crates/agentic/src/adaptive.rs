//! Per-device admission planning. Feed one fresh local observation per heartbeat.
//! A plan is advisory. Check federation permissions at admission and reserve
//! units atomically before starting work. Plans never change Raft membership.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Function {
    Consensus,
    Gateway,
    Execution,
    Verification,
    Storage,
}

impl Function {
    pub const ALL: [Self; 5] = [
        Self::Consensus,
        Self::Gateway,
        Self::Execution,
        Self::Verification,
        Self::Storage,
    ];
}

pub type Units = BTreeMap<Function, u64>;

/// Quantities for a function share a unit (e.g. concurrent calls or bytes).
/// Limits, capacity and demand include existing commitments. Budget shared
/// hardware across functions before reporting capacity. Missing limits,
/// permissions, capacity, demand or health never enable work.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sample {
    pub owner_limits: Units,
    /// From a fresh, verified local view of federation grants.
    pub authorized: BTreeSet<Function>,
    pub capacity: Units,
    pub demand: Units,
    pub in_flight: Units,
    /// Set false on a missed heartbeat or unavailable telemetry.
    pub healthy: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Off,
    Warming,
    Active,
    /// Decline new work. Reconcile existing commitments under current grants.
    Draining,
    /// Eligibility for governance review only.
    Candidate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    OwnerDisabled,
    Unauthorized,
    Unhealthy,
    NoCapacity,
    NoDemand,
    Stabilizing,
    OverLimit,
    AtLimit,
    Ready,
    GovernanceRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub state: State,
    /// Additional units admissible under this observation.
    pub available: u64,
    pub reason: Reason,
}

pub type Plan = BTreeMap<Function, Decision>;

/// Keep one planner per device. Losing eligibility closes admission immediately.
/// Require consecutive eligible observations to reopen it.
pub struct Planner {
    stable_samples: u32,
    streaks: BTreeMap<Function, u32>,
}

impl Default for Planner {
    fn default() -> Self {
        Self::new(2)
    }
}

impl Planner {
    pub fn new(stable_samples: u32) -> Self {
        Self {
            stable_samples: stable_samples.max(1),
            streaks: BTreeMap::new(),
        }
    }

    pub fn update(&mut self, sample: &Sample) -> Plan {
        Function::ALL
            .into_iter()
            .map(|function| {
                let decision = self.decide(function, sample);
                (function, decision)
            })
            .collect()
    }

    fn decide(&mut self, function: Function, sample: &Sample) -> Decision {
        let units = |map: &Units| map.get(&function).copied().unwrap_or_default();
        let owner = units(&sample.owner_limits);
        let capacity = units(&sample.capacity);
        let demand = units(&sample.demand);
        let occupied = units(&sample.in_flight);
        let blocked = if owner == 0 {
            Some(Reason::OwnerDisabled)
        } else if !sample.authorized.contains(&function) {
            Some(Reason::Unauthorized)
        } else if !sample.healthy {
            Some(Reason::Unhealthy)
        } else if capacity == 0 {
            Some(Reason::NoCapacity)
        } else if demand == 0 {
            Some(Reason::NoDemand)
        } else {
            None
        };
        let closed = |state, reason| Decision {
            state,
            reason,
            available: 0,
        };
        // Raft participation is never a local admission or drain decision.
        let consensus = function == Function::Consensus;
        let idle = if !consensus && occupied > 0 {
            State::Draining
        } else {
            State::Off
        };
        if let Some(reason) = blocked {
            self.streaks.remove(&function);
            return closed(idle, reason);
        }
        let streak = self.streaks.entry(function).or_default();
        *streak = streak.saturating_add(1);
        if *streak < self.stable_samples {
            return closed(
                if idle == State::Draining {
                    idle
                } else {
                    State::Warming
                },
                Reason::Stabilizing,
            );
        }
        if consensus {
            return closed(State::Candidate, Reason::GovernanceRequired);
        }
        let limit = owner.min(capacity).min(demand);
        if occupied > limit {
            return closed(State::Draining, Reason::OverLimit);
        }
        if occupied == limit {
            return closed(State::Active, Reason::AtLimit);
        }
        Decision {
            state: State::Active,
            available: limit - occupied,
            reason: Reason::Ready,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Function::*;

    fn healthy() -> Sample {
        let limits: Units = Function::ALL.into_iter().map(|f| (f, 4)).collect();
        Sample {
            owner_limits: limits.clone(),
            authorized: Function::ALL.into(),
            capacity: limits.clone(),
            demand: limits,
            healthy: true,
            ..Default::default()
        }
    }

    #[test]
    fn functions_warm_up_independently_and_consensus_never_self_appoints() {
        let mut planner = Planner::default();
        let mut sample = healthy();
        sample.capacity.remove(&Storage);
        sample.in_flight.insert(Consensus, 1);
        let first = planner.update(&sample);
        assert_eq!(first[&Storage].reason, Reason::NoCapacity);
        assert_eq!(first[&Execution].state, State::Warming);
        sample.capacity.insert(Storage, 1);
        let second = planner.update(&sample);
        assert_eq!(second[&Storage].state, State::Warming);
        for function in [Gateway, Execution, Verification] {
            assert_eq!(second[&function].available, 4);
        }
        assert_eq!(second[&Consensus].state, State::Candidate);
        assert_eq!(second[&Consensus].available, 0);
        sample.healthy = false;
        let down = planner.update(&sample);
        assert!(
            down.values()
                .all(|d| d.state == State::Off && d.available == 0)
        );
        sample.healthy = true;
        assert_eq!(planner.update(&sample)[&Gateway].state, State::Warming);
    }

    #[test]
    fn controls_shrink_immediately_and_revocation_requires_fresh_warmup() {
        let mut planner = Planner::default();
        let mut sample = healthy();
        sample.in_flight.insert(Execution, 1);
        planner.update(&sample);
        assert_eq!(planner.update(&sample)[&Execution].available, 3);
        sample.demand.insert(Execution, 3);
        assert_eq!(planner.update(&sample)[&Execution].available, 2);
        sample.owner_limits.insert(Execution, 2);
        assert_eq!(planner.update(&sample)[&Execution].available, 1);
        sample.capacity.insert(Execution, 1);
        assert_eq!(planner.update(&sample)[&Execution].reason, Reason::AtLimit);
        sample.in_flight.insert(Execution, u64::MAX);
        assert_eq!(
            planner.update(&sample)[&Execution].reason,
            Reason::OverLimit
        );
        sample.authorized.remove(&Execution);
        let revoked = planner.update(&sample)[&Execution];
        assert_eq!(revoked.state, State::Draining);
        assert_eq!(revoked.available, 0);
        assert_eq!(revoked.reason, Reason::Unauthorized);
        sample.in_flight.clear();
        assert_eq!(planner.update(&sample)[&Execution].state, State::Off);
        sample.authorized.insert(Execution);
        assert_eq!(planner.update(&sample)[&Execution].state, State::Warming);
        assert_eq!(planner.update(&sample)[&Execution].available, 1);
    }

    #[test]
    fn missing_inputs_fail_closed() -> serde_json::Result<()> {
        let mut planner = Planner::new(1);
        let mut sample: Sample = serde_json::from_str(
            r#"{
            "owner_limits":{"execution":1},
            "authorized":["execution"],
            "capacity":{"execution":1},
            "demand":{"execution":1}
        }"#,
        )?;
        assert_eq!(
            planner.update(&sample)[&Execution].reason,
            Reason::Unhealthy
        );
        sample.healthy = true;
        let result = planner.update(&sample);
        assert_eq!(result[&Execution].available, 1);
        assert_eq!(result[&Storage].reason, Reason::OwnerDisabled);
        sample.demand.clear();
        assert_eq!(planner.update(&sample)[&Execution].reason, Reason::NoDemand);
        assert!(serde_json::from_str::<Sample>(r#"{"capacity":{"unknown":3}}"#).is_err());
        Ok(())
    }
}
