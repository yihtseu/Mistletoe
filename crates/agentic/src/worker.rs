//! Outbound-only execution for a device with no local Raft state.
use crate::{
    Error, Result,
    adaptive::{Function, Planner, Sample, Units},
    bridge::Bridge,
    config::{self, BridgeConfig, Upstream},
    executor::{Backend, Executor},
    resources::{Admission, Policy, WORKERS},
};
use federation::workers::WorkerDirectory;
use protocol::agentic::{ARGUMENT_REFERENCE, Action, TaskId, TaskState, ToolId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, os::unix::fs::OpenOptionsExt, path::PathBuf};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::{sync::Mutex, task::JoinSet};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerConfig {
    pub bridge: BridgeConfig,
    pub data_dir: PathBuf,
    pub upstreams: BTreeMap<String, Upstream>,
    #[serde(default)]
    pub resources: Policy,
}

pub(crate) struct Worker {
    pub(crate) bridge: Bridge,
    commits: Mutex<()>,
    pub(crate) admission: Admission,
    data_dir: PathBuf,
    outbox: PathBuf,
    upstreams: BTreeMap<String, Upstream>,
    resources: Policy,
    http: reqwest::Client,
    _lock: fs::File,
}

struct Scan {
    revision: u64,
    head: String,
    selected: Option<(TaskId, Function)>,
    tools: Vec<ToolId>,
    available: Units,
    next_expiry: Option<u64>,
    completion: Option<Action>,
}

// The supervisor owns these reservations from selection until the task
// exits, including preflight and receipt publication. The executor rechecks
// actual local capacity independently just before acquiring a lease.
type Active = BTreeMap<TaskId, Function>;

fn availability(mut sample: Sample, active: &Active) -> Units {
    let classes = [Function::Execution, Function::Verification];
    sample.authorized.extend(classes);
    sample.demand = sample.capacity.clone();
    for function in active.values() {
        *sample.in_flight.entry(*function).or_default() += 1;
    }
    let plan = Planner::new(1).update(&sample);
    classes
        .into_iter()
        .map(|f| (f, plan[&f].available))
        .collect()
}

impl Worker {
    fn open(config: WorkerConfig) -> Result<Self> {
        config::validate_upstreams(&config.upstreams)?;
        config::private_dir(&config.data_dir)?;
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(config.data_dir.join("supervisor.lock"))?;
        lock.try_lock().map_err(Error::protocol)?;
        let bridge = Bridge::new(config.bridge)?;
        let outbox = config
            .data_dir
            .join(bridge.config.manifest.application_pin()?);
        config::private_dir(&outbox)?;
        let outbox = outbox.join(bridge.signer().to_string());
        config::private_dir(&outbox)?;
        Ok(Self {
            bridge,
            commits: Mutex::new(()),
            admission: Admission::default(),
            data_dir: config.data_dir,
            outbox,
            upstreams: config.upstreams,
            resources: config.resources,
            http: config::http_client()?,
            _lock: lock,
        })
    }

    fn executor(&self) -> Executor<'_> {
        Executor {
            backend: Backend::Member(self),
            peer: self.bridge.signer(),
            data_dir: &self.data_dir,
            outbox: &self.outbox,
            upstreams: &self.upstreams,
            policy: &self.resources,
            http: &self.http,
            manifest: &self.bridge.config.manifest,
        }
    }

    // Sign against a fresh application head inside the lock. Only retry
    // explicit revision conflicts. Never retry an ambiguous external effect.
    pub(crate) async fn commit(&self, action: Action) -> Result<()> {
        let mut conflicts = 0;
        loop {
            let result = {
                let _turn = self.commits.lock().await;
                self.bridge.apply(action.clone()).await
            };
            match result {
                Ok(ack) if ack["committed"] == true => return Ok(()),
                Ok(_) => return Err(Error::Denied),
                Err(Error::Conflict) if conflicts < 8 => {
                    conflicts += 1;
                    tokio::time::sleep(Duration::from_millis(10 * conflicts)).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn scan(
        &self,
        requested: Option<&TaskId>,
        after: Option<&TaskId>,
        continuous: bool,
        available: Units,
        active: &Active,
    ) -> Result<Scan> {
        let peer = self.bridge.signer();
        let own = peer.to_string();
        let (response, checkpoint) = self.bridge.current().await?;
        let state = response.state.ok_or(Error::Denied)?;
        let trust = self.bridge.trust_at(&checkpoint).await?;
        if !state.can_write(&own, &trust) {
            return Err(Error::Denied);
        }
        let now = journal::journal::now_ms()?;
        let directory = WorkerDirectory::new(&state, &trust, now, |d| &d.agentic)?;
        let jobs = &state.domain.agentic;
        let mut scan = Scan {
            revision: state.revision,
            head: checkpoint.head,
            selected: None,
            available,
            tools: Vec::new(),
            next_expiry: None,
            completion: None,
        };
        // Only a still-running attempt can accept a recovered completion.
        // Never replay an upstream call based on a missing acknowledgement.
        if continuous {
            for job in jobs.tasks.values() {
                if let TaskState::Running { lease } = &job.state
                    && lease.executor == own
                    && !active.contains_key(&job.id)
                    && lease.expires_ms > now
                    && let Some(completion) = self.executor().saved_completion(job)?
                {
                    scan.completion = Some(completion);
                    return Ok(scan);
                }
            }
        }
        for (id, registered) in &jobs.tools {
            let tool = &registered.definition;
            if tool.enabled
                && tool.executors.contains(&own)
                && self
                    .upstreams
                    .get(&tool.service)
                    .is_some_and(|up| up.tools.contains_key(&tool.name))
                && scan.available[&self.resources.function(id)] > 0
            {
                scan.tools.push(id.clone());
                if scan.tools.len() == 64 {
                    break;
                }
            }
        }
        // Advance past a repeatedly failing task without abandoning it.
        let mut wrapped = None;
        for job in jobs.tasks.values() {
            if active.contains_key(&job.id) || requested.is_some_and(|id| id != &job.id) {
                continue;
            }
            match &job.state {
                TaskState::Queued => {
                    if !directory
                        .discover(&job.id)
                        .is_ok_and(|allowed| allowed.contains(&peer))
                    {
                        continue;
                    }
                    let tool = &jobs.tools.get(&job.tool).ok_or(Error::Denied)?.definition;
                    if !self
                        .upstreams
                        .get(&tool.service)
                        .is_some_and(|up| up.tools.contains_key(&tool.name))
                        || serde_json::from_str::<Value>(&job.arguments_json)
                            .map_err(Error::protocol)?
                            .get(ARGUMENT_REFERENCE)
                            .is_some()
                    {
                        continue;
                    }
                    if scan.available[&self.resources.function(&job.tool)] == 0 {
                        if requested.is_some() {
                            return Err(Error::Capacity);
                        }
                        continue;
                    }
                }
                TaskState::Leased { lease }
                | TaskState::Running { lease }
                | TaskState::Uncertain { lease, .. }
                    if requested.is_some() && lease.executor == own => {}
                TaskState::Leased { lease } | TaskState::Running { lease }
                    if requested.is_none() =>
                {
                    scan.next_expiry = Some(
                        scan.next_expiry
                            .map_or(lease.expires_ms, |old| old.min(lease.expires_ms)),
                    );
                    continue;
                }
                _ => continue,
            }
            let selection = (job.id.clone(), self.resources.function(&job.tool));
            if after.is_some_and(|id| &job.id <= id) {
                wrapped.get_or_insert(selection);
                continue;
            }
            scan.selected = Some(selection);
            break;
        }
        scan.selected = scan.selected.or(wrapped);
        if let Some((id, _)) = &scan.selected {
            protocol::validate_digest(&id.0)?;
        }
        Ok(scan)
    }

    async fn offer(&self, scan: &Scan, shared: usize) -> Result<Value> {
        let mut capacity = Units::new();
        let mut tools = Vec::new();
        if shared > 0 {
            for tool in &scan.tools {
                let class = self.resources.function(tool);
                let free = scan.available[&class];
                if free > 0 {
                    capacity.insert(class, free);
                    tools.push(tool);
                }
            }
        }
        // Each class contributes once, even if several tools share it.
        self.advertise(&tools, (shared as u64).min(capacity.values().sum()))
            .await
    }

    async fn advertise(&self, tools: &[&ToolId], slots: u64) -> Result<Value> {
        let body = json!({"ttl_ms":30_000,"slots":slots,"tools":tools});
        tokio::time::timeout(
            Duration::from_secs(5),
            self.bridge.call("worker_heartbeat", body),
        )
        .await
        .map_err(|_| Error::Timeout)?
    }

    // Idle workers only send a bounded heartbeat while the same application
    // revision, identity head and local compute classes remain available.
    async fn poll(
        &self,
        cached: &mut Option<Scan>,
        after: Option<&TaskId>,
        active: &Active,
        shared: usize,
    ) -> Result<Option<(TaskId, Function)>> {
        let available = availability(self.resources.sample().await, active);
        let now = journal::journal::now_ms()?;
        if let Some(scan) = cached.as_ref()
            && scan.available == available
            && scan.next_expiry.is_none_or(|expiry| expiry > now)
        {
            let ack = self.offer(scan, shared).await?;
            if ack["revision"] == scan.revision && ack["identity_head"] == scan.head {
                return Ok(None);
            }
        }
        let mut scan = self.scan(None, after, true, available, active).await?;
        if let Some(completion) = scan.completion {
            *cached = None;
            self.commit(completion).await?;
            return Ok(None);
        }
        if let Some((id, class)) = scan.selected.take() {
            let free = scan.available.get_mut(&class).ok_or(Error::Capacity)?;
            *free = free.checked_sub(1).ok_or(Error::Capacity)?;
            self.offer(&scan, shared - 1).await?;
            return Ok(Some((id, class)));
        }
        if let Some(expiry) = scan.next_expiry
            && expiry <= journal::journal::now_ms()?
        {
            // Tick requeues expired claims and quarantines interrupted effects.
            self.commit(Action::Tick).await?;
            *cached = None;
        } else {
            self.offer(&scan, shared).await?;
            *cached = Some(scan);
        }
        Ok(None)
    }
}

/// Pull at most one queued task. An explicit ID also allows recovery of this
/// worker's lease or local receipt. Never fail over after a possible effect.
pub async fn work_once(config: WorkerConfig, task: Option<TaskId>) -> Result<Value> {
    let worker = Worker::open(config)?;
    let active = Active::new();
    let available = availability(worker.resources.sample().await, &active);
    let (id, _) = worker
        .scan(task.as_ref(), None, false, available, &active)
        .await?
        .selected
        .ok_or(Error::NotFound)?;
    let executor = worker.executor();
    executor.execute(id.clone(), executor.peer).await?;
    executor.execution_outcome(&id).await
}

/// Keep one private supervisor lock. Shutdown can interrupt discovery and
/// backoff, but never cancels a selected job or its receipt publication.
pub async fn work_until(
    config: WorkerConfig,
    poll: Duration,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    work_pool_until(config, poll, 1, stop).await
}

/// Process distinct tasks concurrently within an operator-chosen shared cap.
/// The supervisor is the only scheduler. Signing is serialized but worker
/// calls and durable receipt writes can proceed in parallel.
pub async fn work_pool_until(
    config: WorkerConfig,
    poll: Duration,
    parallelism: usize,
    stop: impl Future<Output = ()>,
) -> Result<()> {
    if !(1..=WORKERS).contains(&parallelism) {
        return Err(Error::protocol(format!(
            "worker parallelism must be 1 to {WORKERS}"
        )));
    }
    if !(Duration::from_millis(200)..=Duration::from_secs(10)).contains(&poll) {
        return Err(Error::protocol(
            "worker polling interval must be 200 to 10000 ms",
        ));
    }
    let worker = Arc::new(Worker::open(config)?);
    let mut active = Active::new();
    let mut jobs = JoinSet::<(TaskId, Result<()>)>::new();
    let mut idle = None;
    let mut after = None;
    let mut delay = poll;
    let mut next = tokio::time::Instant::now();
    tokio::pin!(stop);
    let mut outcome = loop {
        let shared = parallelism - active.len();
        let result = tokio::select! {
            biased;
            _ = &mut stop => break Ok(()),
            Some(done) = jobs.join_next(), if !jobs.is_empty() => {
                let (id, result) = match done {
                    Ok(completed) => completed,
                    Err(error) => break Err(Error::protocol(error)),
                };
                active.remove(&id);
                idle = None;
                if result.is_ok() {
                    next = tokio::time::Instant::now();
                    continue;
                }
                result
            }
            _ = tokio::time::sleep_until(next), if shared > 0 => {
                let choice = tokio::select! {
                    biased;
                    _ = &mut stop => break Ok(()),
                    choice = worker.poll(&mut idle,after.as_ref(), &active, shared) => choice,
                };
                match choice {
                    Ok(Some((id, class))) => {
                        active.insert(id.clone(), class);
                        idle = None;
                        after = Some(id.clone());
                        let worker = worker.clone();
                        jobs.spawn(async move {
                            let executor = worker.executor();
                            let result = executor.execute(id.clone(), executor.peer).await;
                            if result.is_err() {
                                eprintln!("check committed state and receipts for task {}", id.0);
                            }
                            (id, result)
                        });
                        continue;
                    }
                    Ok(None) => Ok(()),
                    Err(error) => Err(error),
                }
            }
        };
        if let Err(error) = result {
            idle = None;
            delay = (delay * 2).min(Duration::from_secs(30));
            eprintln!(
                "worker paused ({:?}), retrying discovery in {} ms",
                error.failure().code,
                delay.as_millis()
            );
        } else {
            delay = poll;
        }
        next = tokio::time::Instant::now() + delay;
    };
    if worker.advertise(&[], 0).await.is_err() {
        eprintln!("worker withdrawal unconfirmed, directory entry will expire");
    }
    // Never drop the JoinSet while a committed effect may still be running.
    while let Some(done) = jobs.join_next().await {
        if let Err(error) = done.map_err(Error::protocol).and_then(|(_, result)| result) {
            outcome = Err(error);
        }
    }
    outcome
}
