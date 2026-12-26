//! Operator-directed replication of raw evidence. Only admins can read or
//! write this isolated store. A digest alone grants no access.
use crate::{Error, Result, adaptive::Function, bridge::Bridge, config, content, server::Runtime};
use identity::PeerId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::Path,
    time::{Duration, Instant},
};

mod policy;
pub use policy::{Policy, run};

pub const MAX_BYTES: usize = 4 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;
const MAX_PENDING: usize = 4;
const MAX_FILES: usize = 2048;
const STORE_BYTES: u64 = 256 * 1024 * 1024;
const IDLE: Duration = Duration::from_secs(60);

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Read {
    digest: String,
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Chunk {
    digest: String,
    offset: usize,
    total: usize,
    /// Preserve a damaged copy before replacing it with verified bytes.
    #[serde(default)]
    repair: bool,
    /// Canonical padded base64. Chunks are exactly 64 KiB except the last.
    #[serde(with = "protocol::base64_pad")]
    #[schemars(with = "String")]
    content: Vec<u8>,
}

pub(crate) fn read_schema() -> Result<Value> {
    serde_json::to_value(schemars::schema_for!(Read)).map_err(Error::protocol)
}

pub(crate) fn write_schema() -> Result<Value> {
    serde_json::to_value(schemars::schema_for!(Chunk)).map_err(Error::protocol)
}

struct Pending {
    last: Instant,
    total: usize,
    repair: bool,
    bytes: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct Transfers {
    pending: BTreeMap<(PeerId, String), Pending>,
}

fn inspect(store: &Path, digest: &str) -> Result<&'static str> {
    protocol::validate_digest(digest)?;
    match content::read_bounded(store, digest, MAX_BYTES) {
        Ok(_) => Ok("present"),
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok("missing"),
        // Only a digest mismatch in a bounded regular file is repairable.
        Err(Error::Protocol(_)) => Ok("corrupt"),
        Err(e) => Err(e),
    }
}

// The node holds its data directory lock and serializes evidence imports
// across the quota check and the atomic publication.
fn publish(store: &Path, digest: &str, bytes: &[u8], repair: bool) -> Result<()> {
    if protocol::digest(bytes) != digest {
        return Err(Error::protocol("evidence digest mismatch"));
    }
    let damaged = match inspect(store, digest)? {
        "present" => return Ok(()),
        "corrupt" if repair => true,
        "missing" => false,
        _ => return Err(Error::protocol("evidence digest mismatch")),
    };
    let mut used = bytes.len() as u64;
    for (index, entry) in fs::read_dir(store)?.enumerate() {
        let entry = entry?;
        if index >= MAX_FILES - 1 || !entry.file_type()?.is_file() {
            return Err(Error::Capacity);
        }
        used = used.saturating_add(entry.metadata()?.len());
        if used > STORE_BYTES {
            return Err(Error::Capacity);
        }
    }
    if damaged {
        // Preserve the old inode, sync the backup and only then replace the
        // invalid digest binding with an atomic rename on the same filesystem.
        let path = store.join(format!("{digest}.evidence"));
        let mut staged = tempfile::NamedTempFile::new_in(store)?;
        staged.write_all(bytes)?;
        staged.as_file().sync_all()?;
        let directory = fs::File::open(store)?;
        fs::hard_link(
            &path,
            store.join(format!("{digest}.corrupt-{}", uuid::Uuid::new_v4())),
        )?;
        directory.sync_all()?;
        staged.persist(path).map_err(Error::protocol)?;
        directory.sync_all()?;
    } else {
        content::put_evidence(store, bytes)?;
    }
    Ok(())
}

impl Transfers {
    fn append(&mut self, store: &Path, actor: PeerId, chunk: Chunk) -> Result<Value> {
        let Chunk {
            digest,
            offset,
            total,
            repair,
            content,
        } = chunk;
        protocol::validate_digest(&digest)?;
        if total > MAX_BYTES
            || offset > total
            || (offset != 0 && offset == total)
            || content.len() != CHUNK.min(total - offset)
        {
            return Err(Error::Capacity);
        }
        self.pending.retain(|_, p| p.last.elapsed() < IDLE);
        let key = (actor, digest);
        if offset == 0 {
            if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&key) {
                return Err(Error::Capacity);
            }
            self.pending.insert(
                key.clone(),
                Pending {
                    last: Instant::now(),
                    total,
                    repair,
                    bytes: Vec::new(),
                },
            );
        }
        let pending = self.pending.get_mut(&key).ok_or(Error::Conflict)?;
        if pending.total != total || pending.repair != repair || pending.bytes.len() != offset {
            return Err(Error::Conflict);
        }
        pending.bytes.extend_from_slice(&content);
        pending.last = Instant::now();
        let next = pending.bytes.len();
        if next == total {
            let completed = self.pending.remove(&key).ok_or(Error::Conflict)?;
            publish(store, &key.1, &completed.bytes, repair)?;
        }
        Ok(json!({"digest":key.1,"next":next,"stored":next == total}))
    }
}

pub(crate) async fn handle(
    runtime: &Runtime,
    actor: PeerId,
    tool: &str,
    input: Value,
) -> Result<Value> {
    let cluster = runtime.federation.cluster().ok_or(Error::Denied)?;
    if !cluster.voters().contains_key(&cluster.id) {
        return Err(Error::Denied);
    }
    let slot = runtime.reserve(Function::Storage).await?;
    let store = runtime.config.data_dir.join("replica-evidence");
    let mut transfers = runtime.evidence.clone().lock_owned().await;
    let read = tool == "evidence_get";
    let check = tool == "evidence_check";
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        config::private_dir(&store)?;
        if !store.symlink_metadata()?.is_dir() {
            return Err(Error::Denied);
        }
        if check {
            let Read { digest } = serde_json::from_value(input).map_err(Error::protocol)?;
            Ok(json!({"digest":digest,"state":inspect(&store, &digest)?}))
        } else if read {
            let Read { digest } = serde_json::from_value(input).map_err(Error::protocol)?;
            let bytes = content::read_bounded(&store, &digest, MAX_BYTES)?;
            Ok(json!({"digest":digest,"content":multibase::Base::Base64Pad.encode(bytes)}))
        } else {
            transfers.append(
                &store,
                actor,
                serde_json::from_value(input).map_err(Error::protocol)?,
            )
        }
    })
    .await
    .map_err(Error::protocol)?
}

/// Read a single verified blob. Callers supply the digest independently.
pub async fn read(client: &Bridge, digest: &str) -> Result<Vec<u8>> {
    protocol::validate_digest(digest)?;
    let value = client
        .call("evidence_get", json!({"digest":digest}))
        .await?;
    let text = value["content"].as_str().ok_or(Error::Denied)?;
    if value["digest"] != digest || text.len() > MAX_BYTES.div_ceil(3) * 4 {
        return Err(Error::Denied);
    }
    let bytes = multibase::Base::Base64Pad
        .decode(text)
        .map_err(Error::protocol)?;
    if bytes.len() > MAX_BYTES || protocol::digest(&bytes) != digest {
        return Err(Error::Denied);
    }
    Ok(bytes)
}

/// Send ordered, signed chunks. On interruption, restart at offset zero.
pub async fn write(client: &Bridge, bytes: &[u8]) -> Result<String> {
    upload(client, bytes, false).await
}

async fn upload(client: &Bridge, bytes: &[u8], repair: bool) -> Result<String> {
    if bytes.len() > MAX_BYTES {
        return Err(Error::Capacity);
    }
    let digest = protocol::digest(bytes);
    let mut offset = 0;
    loop {
        let next = (offset + CHUNK).min(bytes.len());
        let chunk = Chunk {
            digest: digest.clone(),
            offset,
            total: bytes.len(),
            repair,
            content: bytes[offset..next].to_vec(),
        };
        let ack = client
            .call(
                "evidence_put",
                serde_json::to_value(chunk).map_err(Error::protocol)?,
            )
            .await?;
        if ack["digest"] != digest || ack["next"] != next || ack["stored"] != (next == bytes.len())
        {
            return Err(Error::Denied);
        }
        if next == bytes.len() {
            return Ok(digest);
        }
        offset = next;
    }
}

/// Copy one blob across two explicitly trusted endpoints of the same federation.
/// Confirm the destination with an independent read before reporting success.
pub async fn replicate(source: &Bridge, target: &Bridge, digest: &str) -> Result<usize> {
    if source.config.node_peer == target.config.node_peer
        || source.config.manifest.application_pin()? != target.config.manifest.application_pin()?
    {
        return Err(Error::Denied);
    }
    for client in [source, target] {
        let status = client.call("consensus_status", json!({})).await?;
        let voters = status["voters"].as_object().ok_or(Error::Denied)?;
        if status["converged"] != true
            || ![source, target].iter().all(|node| {
                voters
                    .values()
                    .any(|voter| voter["peer"] == node.config.node_peer)
            })
        {
            return Err(Error::Denied);
        }
    }
    let bytes = read(source, digest).await?;
    write(target, &bytes).await?;
    Ok(read(target, digest).await?.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_enforces_actor_offsets_limits_and_digest_before_publication() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = temp.path();
        let mut staging = Transfers::default();
        let actor = identity::Identity::generate().peer_id();
        let other = identity::Identity::generate().peer_id();
        let digest = protocol::digest(&vec![0; CHUNK + 1]);
        let first = || Chunk {
            digest: digest.clone(),
            offset: 0,
            total: CHUNK + 1,
            repair: false,
            content: vec![0; CHUNK],
        };
        let last = || Chunk {
            digest: digest.clone(),
            offset: CHUNK,
            total: CHUNK + 1,
            repair: false,
            content: vec![0],
        };
        assert!(staging.append(store, actor, last()).is_err());
        assert!(
            staging
                .append(
                    store,
                    actor,
                    Chunk {
                        total: MAX_BYTES + 1,
                        ..first()
                    }
                )
                .is_err()
        );
        staging.append(store, actor, first())?;
        assert!(staging.append(store, other, last()).is_err());
        assert!(
            staging
                .append(
                    store,
                    actor,
                    Chunk {
                        content: vec![1],
                        ..last()
                    }
                )
                .is_err()
        );
        assert!(fs::read_dir(store)?.next().is_none());

        staging.append(store, actor, first())?;
        staging.append(store, actor, first())?;
        assert_eq!(staging.append(store, actor, last())?["stored"], true);
        assert_eq!(content::evidence(store, &digest)?, vec![0; CHUNK + 1]);
        fs::File::create(store.join("quota"))?.set_len(STORE_BYTES)?;
        assert!(matches!(
            publish(store, &protocol::digest(b"x"), b"x", false),
            Err(Error::Capacity)
        ));
        Ok(())
    }
}
