//! Append-only identity history with pinned genesis and durable anti-rollback checkpoints.
use crate::{Error, Result};
use identity::trust::TrustState;
use protocol::{
    MAX_TRUST_PAGE, MAX_TRUST_RECORD, TrustCheckpoint, TrustGenesis, TrustRecord, TrustRequirement,
};
use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use tokio::sync::watch;
const MAX_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CHECKPOINT_BYTES: u64 = 1024;

fn bytes<T: serde::Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(Error::protocol)
}
fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
fn save_checkpoint(path: &Path, checkpoint: &TrustCheckpoint) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(parent(path))?;
    file.write_all(&bytes(checkpoint)?)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| Error::Io(e.error))?;
    #[cfg(unix)]
    File::open(parent(path))?.sync_all()?;
    Ok(())
}
#[derive(Clone, Debug)]
struct Verified {
    state: Option<Arc<TrustState>>,
    synced: Instant,
    current: bool,
}
#[derive(Clone, Debug)]
pub struct TrustView {
    receiver: watch::Receiver<Verified>,
    max_staleness: Duration,
}
impl TrustView {
    pub fn state(&self) -> Result<Arc<TrustState>> {
        let current = self.receiver.borrow();
        if self.receiver.has_changed().is_err()
            || !current.current
            || current.synced.elapsed() >= self.max_staleness
        {
            return Err(Error::AuthorityUnavailable);
        }
        current.state.clone().ok_or(Error::AuthorityUnavailable)
    }
    pub fn authorize(
        &self,
        device: &str,
        audience: &str,
        service: &str,
        requirement: &TrustRequirement,
    ) -> Result<String> {
        let state = self.state()?;
        let member = state.member_for_device(device).ok_or(Error::Denied)?;
        if !requirement.clubs.is_empty()
            && !requirement.clubs.iter().any(|c| state.is_member(member, c))
        {
            return Err(Error::Denied);
        }
        if let Some(permission) = &requirement.permission {
            if !state.permits(device, audience, service, permission) {
                return Err(Error::Denied);
            }
        } else if requirement.clubs.is_empty() {
            return Err(Error::Denied);
        }
        Ok(member.into())
    }
    pub fn mark_seen(&mut self) {
        self.receiver.borrow_and_update();
    }
    pub async fn changed(&mut self) -> Result<()> {
        self.receiver
            .changed()
            .await
            .map_err(|_| Error::AuthorityUnavailable)
    }
    pub fn remaining(&self) -> Duration {
        self.max_staleness
            .saturating_sub(self.receiver.borrow().synced.elapsed())
    }
}
struct Location {
    segment: usize,
    offset: u64,
    size: usize,
}

struct Segments {
    paths: Vec<PathBuf>,
    file: File,
    active_bytes: u64,
    total_bytes: u64,
    limit: u64,
}

impl Segments {
    // Segment zero retains the configured path. Numbered successors are immutable
    // after rotation and are never reused, even after an uncertain write.
    fn paths(path: &Path) -> Result<Vec<PathBuf>> {
        let dir = path.with_extension("trust-segments");
        let mut paths = vec![path.to_owned()];
        if dir.try_exists()? {
            for entry in std::fs::read_dir(&dir)? {
                let entry = entry?;
                if !entry.file_type()?.is_file() {
                    return Err(Error::protocol("unexpected identity segment"));
                }
                paths.push(entry.path());
            }
            paths[1..].sort();
            for (n, path) in paths.iter().enumerate().skip(1) {
                if *path != dir.join(format!("{n:016}.jsonl")) {
                    return Err(Error::protocol("missing or unexpected identity segment"));
                }
            }
        }
        Ok(paths)
    }

    fn write(&mut self, encoded: &[u8]) -> Result<Location> {
        let size = encoded.len() + 1;
        if self.active_bytes + size as u64 > self.limit {
            let dir = self.paths[0].with_extension("trust-segments");
            if !dir.try_exists()? {
                std::fs::create_dir(&dir)?;
                #[cfg(unix)]
                File::open(parent(&dir))?.sync_all()?;
            }
            let path = dir.join(format!("{:016}.jsonl", self.paths.len()));
            self.file = OpenOptions::new()
                .create_new(true)
                .append(true)
                .open(&path)?;
            #[cfg(unix)]
            File::open(&dir)?.sync_all()?;
            self.paths.push(path);
            self.active_bytes = 0;
        }
        let location = Location {
            segment: self.paths.len() - 1,
            offset: self.active_bytes,
            size,
        };
        self.file.write_all(encoded)?;
        self.file.write_all(b"\n")?;
        self.file.sync_all()?;
        self.active_bytes += size as u64;
        self.total_bytes += size as u64;
        Ok(location)
    }
}

// Readers never acquire the asynchronous writer mutex. In particular a
// submitting client may retain that mutex while waiting for a Raft commit.
// Only durable prefixes are visible here. Live authorization still requires
// a fresh TrustView.
#[derive(Clone)]
pub(crate) struct TrustReader {
    index: Arc<RwLock<HistoryIndex>>,
    _lock: Arc<File>,
}
struct HistoryIndex {
    paths: Vec<PathBuf>,
    records: Vec<Location>,
    heads: Vec<String>,
    state: Option<Arc<TrustState>>,
}
impl HistoryIndex {
    fn position(&self, checkpoint: &TrustCheckpoint) -> Result<usize> {
        if checkpoint.genesis != self.heads[0] {
            return Err(Error::Denied);
        }
        let position = usize::try_from(checkpoint.sequence).map_err(Error::protocol)?;
        if self.heads.get(position) != Some(&checkpoint.head) {
            return Err(Error::protocol("identity rollback or fork detected"));
        }
        Ok(position)
    }
    fn read_records(&self, start: usize, end: usize) -> Result<Vec<TrustRecord>> {
        let mut page = Vec::with_capacity(end - start);
        let mut index = start;
        let mut line = Vec::new();
        while index < end {
            let first = &self.records[index];
            let mut file = File::open(&self.paths[first.segment])?;
            file.seek(SeekFrom::Start(first.offset))?;
            while index < end && self.records[index].segment == first.segment {
                line.resize(self.records[index].size, 0);
                file.read_exact(&mut line)?;
                let record: TrustRecord = serde_json::from_slice(&line).map_err(Error::protocol)?;
                if line.last() != Some(&b'\n')
                    || protocol::digest(&bytes(&record)?) != self.heads[index + 1]
                {
                    return Err(Error::protocol("identity record changed on disk"));
                }
                page.push(record);
                index += 1;
            }
        }
        Ok(page)
    }
}
impl TrustReader {
    fn read(&self) -> Result<std::sync::RwLockReadGuard<'_, HistoryIndex>> {
        self.index.read().map_err(|_| Error::Stopped)
    }
    #[cfg(feature = "consensus")]
    pub(crate) fn current(&self) -> Result<Arc<TrustState>> {
        self.read()?
            .state
            .clone()
            .ok_or(Error::AuthorityUnavailable)
    }
    #[cfg(feature = "consensus")]
    pub(crate) fn has_checkpoint(&self, pin: &TrustCheckpoint) -> bool {
        self.read().and_then(|index| index.position(pin)).is_ok()
    }
    pub(crate) fn visit_range(
        &self,
        from: Option<&TrustCheckpoint>,
        to: &TrustCheckpoint,
        mut visit: impl FnMut(&TrustRecord) -> Result<()>,
    ) -> Result<()> {
        let mut start = from.map_or(Ok(0), |head| self.read()?.position(head))?;
        let end = self.read()?.position(to)?;
        if start > end {
            return Err(Error::Denied);
        }
        while start < end {
            let next = start.saturating_add(MAX_TRUST_PAGE).min(end);
            let page = self.read()?.read_records(start, next)?;
            for record in page {
                visit(&record)?;
            }
            start = next;
        }
        Ok(())
    }
}
/// The log owner publishes views only after durable verification. A replica starts stale.
pub struct TrustLog {
    genesis: TrustGenesis,
    segments: Segments,
    pub(crate) reader: TrustReader,
    checkpoint_path: PathBuf,
    state: Arc<TrustState>,
    poisoned: bool,
    updates: watch::Sender<Verified>,
}
impl TrustLog {
    pub fn open_with_namespace(
        path: &Path,
        genesis: &TrustGenesis,
        pinned: &str,
        namespace: protocol::Namespace,
    ) -> Result<Self> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path.with_extension("trust-lock"))?;
        lock.try_lock().map_err(Error::protocol)?;
        let mut state = TrustState::new_with_namespace(genesis, pinned, namespace)?;
        let paths = Segments::paths(path)?;
        let mut records = Vec::new();
        let mut heads = vec![state.checkpoint().head.clone()];
        let mut total_bytes = 0;
        for (segment, path) in paths.iter().enumerate() {
            let file = OpenOptions::new()
                .create(paths.len() == 1)
                .truncate(false)
                .read(true)
                .append(paths.len() == 1)
                .open(path)?;
            if file.metadata()?.len() > MAX_SEGMENT_BYTES {
                return Err(Error::Capacity);
            }
            let mut reader = BufReader::new(file);
            let mut offset = 0;
            let mut line = Vec::new();
            loop {
                line.clear();
                let size = std::io::Read::take(&mut reader, (MAX_TRUST_RECORD + 2) as u64)
                    .read_until(b'\n', &mut line)?;
                if size == 0 {
                    break;
                }
                if size > MAX_TRUST_RECORD + 1 || line.last() != Some(&b'\n') {
                    return Err(Error::protocol(
                        "incomplete identity log; preserve it for recovery",
                    ));
                }
                let record: TrustRecord = serde_json::from_slice(&line).map_err(Error::protocol)?;
                state.apply(&record)?;
                heads.push(state.checkpoint().head.clone());
                records.push(Location {
                    segment,
                    offset,
                    size,
                });
                offset += size as u64;
            }
            if offset == 0 && segment + 1 < paths.len() {
                return Err(Error::protocol("empty interior identity segment"));
            }
            total_bytes += offset;
        }
        let file = OpenOptions::new()
            .append(true)
            .open(paths.last().ok_or(Error::NotFound)?)?;
        let segments = Segments {
            active_bytes: file.metadata()?.len(),
            total_bytes,
            paths,
            file,
            limit: MAX_SEGMENT_BYTES,
        };
        let checkpoint_path = path.with_extension("trust-checkpoint");
        if checkpoint_path.try_exists()? {
            if checkpoint_path.metadata()?.len() > MAX_CHECKPOINT_BYTES {
                return Err(Error::Capacity);
            }
            let checkpoint: TrustCheckpoint =
                serde_json::from_slice(&std::fs::read(&checkpoint_path)?)
                    .map_err(Error::protocol)?;
            if checkpoint.genesis != pinned
                || heads.get(usize::try_from(checkpoint.sequence).map_err(Error::protocol)?)
                    != Some(&checkpoint.head)
            {
                return Err(Error::protocol("identity rollback or fork detected"));
            }
        } else if !records.is_empty() {
            // Explicit import is required; deleting the checkpoint is not a reset switch.
            return Err(Error::protocol(
                "identity checkpoint missing for nonempty log",
            ));
        }
        save_checkpoint(&checkpoint_path, state.checkpoint())?;
        let (updates, _) = watch::channel(Verified {
            state: None,
            synced: Instant::now(),
            current: false,
        });
        let state = Arc::new(state);
        let reader = TrustReader {
            index: Arc::new(RwLock::new(HistoryIndex {
                paths: segments.paths.clone(),
                records,
                heads,
                state: Some(state.clone()),
            })),
            _lock: Arc::new(lock),
        };
        Ok(Self {
            genesis: genesis.clone(),
            segments,
            reader,
            checkpoint_path,
            state,
            poisoned: false,
            updates,
        })
    }
    /// Sum of signed JSONL bytes across all segments, excluding sidecars.
    pub fn log_bytes(&self) -> u64 {
        self.segments.total_bytes
    }
    pub fn segment_count(&self) -> usize {
        self.segments.paths.len()
    }
    pub fn state(&self) -> &TrustState {
        &self.state
    }
    pub fn state_arc(&self) -> Arc<TrustState> {
        self.state.clone()
    }
    pub fn has_checkpoint(&self, checkpoint: &TrustCheckpoint) -> bool {
        self.position(checkpoint).is_ok()
    }
    /// Visit the signed records in (from, to]. Validate both bounds before
    /// invoking the callback and verify each bounded page against the index.
    pub fn visit_range(
        &self,
        from: Option<&TrustCheckpoint>,
        to: &TrustCheckpoint,
        visit: impl FnMut(&TrustRecord) -> Result<()>,
    ) -> Result<()> {
        if self.poisoned {
            return Err(Error::Stopped);
        }
        self.reader.visit_range(from, to, visit)
    }
    pub fn genesis(&self) -> &TrustGenesis {
        &self.genesis
    }
    /// Match an initial signed manifest against the verified index and append
    /// only records beyond the local head. A shorter manifest never rolls back.
    pub fn ensure_prefix(&mut self, manifest: &[TrustRecord]) -> Result<()> {
        if self.poisoned {
            return Err(Error::Stopped);
        }
        for (i, record) in manifest.iter().enumerate() {
            if let Some(head) = {
                let index = self.reader.read()?;
                index.heads.get(i + 1).cloned()
            } {
                if protocol::digest(&bytes(record)?) != head {
                    return Err(Error::Denied);
                }
            } else {
                self.append(record.clone())?;
            }
        }
        Ok(())
    }
    /// A forward reference with no inline records is resolved against each
    /// voter's independently verified log. Limit the *cumulative* inline prefix
    /// so many small deltas cannot fill a Raft snapshot with identity records.
    pub fn consensus_delta(
        &self,
        from: Option<&TrustCheckpoint>,
    ) -> Result<crate::journal::TrustHistory> {
        if self.state.checkpoint().sequence as usize <= MAX_TRUST_PAGE
            && self.log_bytes() <= 2 * 1024 * 1024
        {
            return self.history_since(from);
        }
        if let Some(pin) = from {
            self.position(pin)?;
        }
        if self.poisoned {
            return Err(Error::Stopped);
        }
        Ok(crate::journal::TrustHistory {
            genesis: self.genesis.clone(),
            records: Vec::new(),
        })
    }
    pub fn history_since(
        &self,
        checkpoint: Option<&TrustCheckpoint>,
    ) -> Result<crate::journal::TrustHistory> {
        let initial = TrustCheckpoint {
            genesis: self.state.checkpoint().genesis.clone(),
            sequence: 0,
            head: self.state.checkpoint().genesis.clone(),
        };
        let checkpoint = checkpoint.unwrap_or(&initial);
        let start = self.position(checkpoint)?;
        Ok(crate::journal::TrustHistory {
            genesis: self.genesis.clone(),
            records: self.read_records(start, self.state.checkpoint().sequence as usize)?,
        })
    }
    pub fn view(&self, max_staleness: Duration) -> Result<TrustView> {
        if max_staleness.is_zero() {
            return Err(Error::Denied);
        }
        let receiver = self.updates.subscribe();
        self.updates.send_if_modified(|v| {
            if v.current && v.state.is_none() {
                v.state = Some(self.state_arc());
            }
            false
        });
        Ok(TrustView {
            receiver,
            max_staleness,
        })
    }
    /// Call only after reaching the authenticated source's complete head, or as the configured writer.
    pub fn mark_current(&self) -> Result<()> {
        self.mark_current_at(Instant::now())
    }
    /// Charge transit, verification and durability time against the freshness
    /// budget. A late response must never renew an expired authorization.
    pub fn mark_current_at(&self, observed: Instant) -> Result<()> {
        if observed > Instant::now() {
            return Err(Error::Denied);
        }
        if self.poisoned {
            return Err(Error::Stopped);
        }
        self.updates.send_modify(|v| {
            if v.state.is_none() && self.updates.receiver_count() > 0 {
                v.state = Some(self.state_arc());
            }
            v.synced = observed;
            v.current = true;
        });
        Ok(())
    }
    pub fn mark_stale(&self) {
        self.updates.send_modify(|v| {
            v.current = false;
            v.state = None;
        });
    }
    pub fn page(&self, checkpoint: &TrustCheckpoint) -> Result<Vec<TrustRecord>> {
        let start = self.position(checkpoint)?;
        self.read_records(
            start,
            (self.state.checkpoint().sequence as usize).min(start.saturating_add(MAX_TRUST_PAGE)),
        )
    }
    fn position(&self, checkpoint: &TrustCheckpoint) -> Result<usize> {
        if self.poisoned {
            return Err(Error::Stopped);
        }
        self.reader.read()?.position(checkpoint)
    }
    fn read_records(&self, start: usize, end: usize) -> Result<Vec<TrustRecord>> {
        self.reader.read()?.read_records(start, end)
    }
    pub fn append(&mut self, record: TrustRecord) -> Result<()> {
        if self.poisoned {
            return Err(Error::Stopped);
        }
        let mut durable = None;
        let result = TrustState::stage_shared(&mut self.state, &record, |encoded, checkpoint| {
            // Any uncertain write forces verified recovery before further use.
            self.poisoned = true;
            let location = self.segments.write(encoded)?;
            save_checkpoint(&self.checkpoint_path, checkpoint)?;
            durable = Some((location, checkpoint.head.clone()));
            Ok(())
        });
        let publish = match result {
            Ok(change) => change,
            Err(error) => {
                if self.poisoned {
                    self.updates.send_modify(|v| {
                        v.current = false;
                        v.state = None;
                    });
                }
                return Err(error);
            }
        };
        let (location, head) = durable.ok_or(Error::Stopped)?;
        let mut index = self.reader.index.write().map_err(|_| Error::Stopped)?;
        if index.paths.len() != self.segments.paths.len() {
            index.paths.clone_from(&self.segments.paths);
        }
        index.records.push(location);
        index.heads.push(head);
        // Drop the index reference too, so make_mut can retain the allocation.
        index.state = None;
        self.poisoned = false;
        self.updates.send_modify(|v| {
            // While the channel is write-locked, release its own reference.
            // Only readers retaining an older snapshot require copy-on-write.
            v.state = None;
            let current = publish();
            index.state = Some(current.clone());
            v.state = (v.current && self.updates.receiver_count() > 0).then_some(current);
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;
    use identity::trust::{GenesisBuilder, RecordBuilder};
    use protocol::{Namespace, TrustAction};

    fn service(log: &TrustLog, founder: &Identity, name: &str) -> Result<TrustRecord> {
        let mut draft = RecordBuilder::new(
            log.state(),
            TrustAction::RegisterService {
                audience: founder.peer_id().to_string(),
                club: "lab".into(),
                service: name.into(),
            },
        );
        draft.sign(founder)?;
        draft.finish()
    }

    #[test]
    fn live_views_share_the_writer_until_a_reader_pins_a_snapshot() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("live.jsonl");
        let founder = Identity::generate();
        let peer = founder.peer_id().to_string();
        let namespace = Namespace::new("live", 1)?;
        let (genesis, pin) = GenesisBuilder::new(namespace.clone(), 1)
            .founder(founder.peer_id(), "lab", founder.public_key())
            .build()?;
        let mut log = TrustLog::open_with_namespace(&path, &genesis, &pin, namespace)?;
        let view = log.view(Duration::from_secs(60))?;
        log.mark_current()?;
        log.append(service(&log, &founder, "app")?)?;
        let after_service = log.state().checkpoint().clone();
        let current = Arc::as_ptr(&log.state);
        for i in 0..=MAX_TRUST_PAGE {
            let mut grant = RecordBuilder::grant_permission(
                log.state(),
                format!("grant-{i}"),
                &peer,
                "app",
                format!("kind-{i}"),
            );
            grant.sign(&founder)?;
            log.append(grant.build())?;
            assert_eq!(current, Arc::as_ptr(&view.state()?));
        }
        let pinned = view.state()?;
        assert!(Arc::ptr_eq(&pinned, &log.state_arc()));
        let mut revoke = RecordBuilder::new(
            log.state(),
            TrustAction::RevokePermission {
                id: "grant-0".into(),
            },
        );
        revoke.sign(&founder)?;
        log.append(revoke.build())?;
        assert!(pinned.permits(&peer, &peer, "app", "kind-0"));
        assert!(!view.state()?.permits(&peer, &peer, "app", "kind-0"));
        assert!(Arc::ptr_eq(&view.state()?, &log.state_arc()));
        assert!(log.has_checkpoint(pinned.checkpoint()));
        let mut visited = Vec::new();
        log.visit_range(Some(&after_service), pinned.checkpoint(), |record| {
            visited.push(record.sequence);
            Ok(())
        })?;
        assert_eq!(
            visited,
            (2..=pinned.checkpoint().sequence).collect::<Vec<_>>()
        );
        let fork = TrustCheckpoint {
            head: "0".repeat(64),
            ..after_service.clone()
        };
        assert!(!log.has_checkpoint(&fork));
        for (from, to) in [
            (Some(&after_service), &fork),
            (Some(&fork), pinned.checkpoint()),
            (Some(pinned.checkpoint()), &after_service),
        ] {
            assert!(
                log.visit_range(from, to, |_| panic!("invalid range reached visitor"))
                    .is_err()
            );
        }
        let mut seen = 0;
        assert!(matches!(
            log.visit_range(None, pinned.checkpoint(), |record| {
                seen += 1;
                assert_eq!(record.sequence, 1);
                Err(Error::Stopped)
            }),
            Err(Error::Stopped)
        ));
        assert_eq!(seen, 1);
        Ok(())
    }

    #[test]
    fn segmented_pages_replay_and_reject_forks_and_missing_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("identity.jsonl");
        let founder = Identity::generate();
        let namespace = Namespace::new("segments", 1)?;
        let (genesis, pin) = GenesisBuilder::new(namespace.clone(), 1)
            .founder(founder.peer_id(), "lab", founder.public_key())
            .build()?;
        let open = || TrustLog::open_with_namespace(&path, &genesis, &pin, namespace.clone());
        let mut log = open()?;
        let initial = log.state().checkpoint().clone();
        log.mark_current_at(Instant::now() - Duration::from_secs(60))?;
        let view = log.view(Duration::from_secs(30))?;
        assert!(view.state().is_err());
        log.mark_current()?;
        assert_eq!(view.state()?.checkpoint(), &initial);
        let alpha = service(&log, &founder, "alpha")?;
        log.ensure_prefix(std::slice::from_ref(&alpha))?;
        let first = log.state().checkpoint().clone();
        log.segments.limit = log.log_bytes() + 1024;
        log.append(service(&log, &founder, "beta")?)?;
        log.append(service(&log, &founder, "gamma")?)?;
        let head = log.state().checkpoint().clone();
        log.ensure_prefix(std::slice::from_ref(&alpha))?;
        let mut fork = alpha;
        fork.signatures[0].signature[0] ^= 1;
        assert!(log.ensure_prefix(&[fork]).is_err());
        assert_eq!(log.state().checkpoint(), &head);
        assert_eq!(log.segment_count(), 3);
        assert_eq!(view.state()?.checkpoint(), &head);
        let middle = log.segments.paths[1].clone();
        let total = log.log_bytes();
        drop(log);

        let log = open()?;
        assert_eq!(log.state().checkpoint(), &head);
        assert_eq!(log.log_bytes(), total);
        assert_eq!(log.page(&initial)?.len(), 3);
        assert_eq!(log.page(&first)?[0].sequence, 2);
        assert_eq!(log.history_since(Some(&first))?.records.len(), 2);
        assert!(log.page(&head)?.is_empty());
        assert!(
            log.page(&TrustCheckpoint {
                head: head.head,
                ..first.clone()
            })
            .is_err()
        );
        let original = std::fs::read(&middle)?;
        let mut changed = original.clone();
        let at = changed.windows(6).position(|v| v == br#""beta""#).unwrap();
        changed[at + 1] = b'z';
        std::fs::write(&middle, changed)?;
        assert!(log.page(&first).is_err());
        drop(log);
        assert!(open().is_err());
        std::fs::write(&middle, &original[..original.len() - 1])?;
        assert!(open().is_err());
        std::fs::remove_file(middle)?;
        assert!(open().is_err());
        Ok(())
    }

    #[test]
    fn uncertain_checkpoint_fails_closed_then_recovers_verified_tail() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("identity.jsonl");
        let founder = Identity::generate();
        let namespace = Namespace::new("segments", 1)?;
        let (genesis, pin) = GenesisBuilder::new(namespace.clone(), 1)
            .founder(founder.peer_id(), "lab", founder.public_key())
            .build()?;
        let open = || TrustLog::open_with_namespace(&path, &genesis, &pin, namespace.clone());
        let mut log = open()?;
        let view = log.view(Duration::from_secs(30))?;
        log.mark_current()?;
        log.append(service(&log, &founder, "alpha")?)?;
        let first = log.state().checkpoint().clone();
        log.segments.limit = log.log_bytes() + 1024;
        let checkpoint = log.checkpoint_path.clone();
        let saved = dir.path().join("saved");
        std::fs::rename(&checkpoint, &saved)?;
        std::fs::create_dir(&checkpoint)?;
        let beta = service(&log, &founder, "beta")?;
        assert!(matches!(log.append(beta.clone()), Err(Error::Io(_))));
        assert_eq!(log.state().checkpoint(), &first);
        assert!(view.state().is_err());
        assert!(log.mark_current().is_err());
        assert!(log.page(&first).is_err());
        assert!(matches!(log.append(beta), Err(Error::Stopped)));
        drop(log);
        std::fs::remove_dir(&checkpoint)?;
        assert!(open().is_err());
        std::fs::rename(saved, &checkpoint)?;
        let mut recovered = open()?;
        assert_eq!(recovered.state().checkpoint().sequence, 2);
        assert_eq!(recovered.page(&first)?.len(), 1);
        recovered.append(service(&recovered, &founder, "gamma")?)?;
        drop(recovered);
        assert_eq!(open()?.state().checkpoint().sequence, 3);
        Ok(())
    }
}
