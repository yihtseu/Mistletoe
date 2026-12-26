//! Local content-addressed storage for Merkle bundles and raw receipt evidence.
//! The caller controls the store and must keep source directories stable during import.
use crate::{Error, Result, artifact};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

const MAX_EVIDENCE_BYTES: usize = 64 * 1024 * 1024;

/// Receipt evidence uses the digest of raw bytes, without a file name.
pub fn put_evidence(store: &Path, bytes: &[u8]) -> Result<String> {
    if bytes.len() > MAX_EVIDENCE_BYTES {
        return Err(Error::Capacity);
    }
    let digest = protocol::digest(bytes);
    fs::create_dir_all(store)?;
    let mut staged = tempfile::NamedTempFile::new_in(store)?;
    staged.write_all(bytes)?;
    staged.as_file().sync_all()?;
    match staged.persist_noclobber(store.join(format!("{digest}.evidence"))) {
        Ok(_) => {}
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
            evidence(store, &digest)?;
        }
        Err(e) => return Err(e.error.into()),
    }
    fs::File::open(store)?.sync_all()?;
    Ok(digest)
}

/// Pass this reader to verification::verify_export for offline checks.
pub fn evidence(store: &Path, digest: &str) -> Result<Vec<u8>> {
    read_bounded(store, digest, MAX_EVIDENCE_BYTES)
}

pub(crate) fn read_bounded(store: &Path, digest: &str, limit: usize) -> Result<Vec<u8>> {
    protocol::validate_digest(digest)?;
    let path = store.join(format!("{digest}.evidence"));
    if !path.symlink_metadata()?.is_file() {
        return Err(Error::Denied);
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Error::Capacity);
    }
    if protocol::digest(&bytes) != digest {
        return Err(Error::protocol("evidence digest mismatch"));
    }
    Ok(bytes)
}

pub fn put(store: &Path, bundle: &Path) -> Result<String> {
    fs::create_dir_all(store)?;
    if store.canonicalize()?.starts_with(bundle.canonicalize()?) {
        return Err(Error::protocol(
            "store must be outside the source directory",
        ));
    }
    let stage = tempfile::tempdir_in(store)?;
    let digest = artifact::read_bundle(bundle, Some(stage.path()))?;
    let target = store.join(&digest);
    if let Err(error) = fs::rename(stage.path(), &target) {
        // An identical concurrent import may have won the rename.
        if !target.try_exists()? {
            return Err(error.into());
        }
        if artifact::bundle_digest(&target)? != digest {
            return Err(Error::protocol("stored bundle digest mismatch"));
        }
    }
    fs::File::open(store)?.sync_all()?;
    Ok(digest)
}

/// Verify the copy before publishing it. Never return partially verified bytes.
pub fn fetch(store: &Path, digest: &str, output: &Path) -> Result<()> {
    protocol::validate_digest(digest)?;
    if output.try_exists()? {
        return Err(Error::protocol("output already exists"));
    }
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let source = store.join(digest);
    if parent.canonicalize()?.starts_with(store.canonicalize()?) {
        return Err(Error::protocol("output must be outside the store"));
    }
    let stage = tempfile::tempdir_in(parent)?;
    if artifact::read_bundle(&source, Some(stage.path()))? != digest {
        return Err(Error::protocol("stored bundle digest mismatch"));
    }
    fs::rename(stage.path(), output)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn large_evidence_round_trip_and_corruption() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let store = dir.join("store");
        let bundle = dir.join("source");
        let output = dir.join("out");
        let file = "evidence/test.bin";
        fs::create_dir_all(bundle.join("evidence"))?;
        let bytes = vec![42; protocol::agentic::MAX_JSON_BYTES + 1];
        let id = put_evidence(&store, &bytes)?;
        assert_eq!(id, protocol::digest(&bytes));
        assert_eq!(put_evidence(&store, &bytes)?, id);
        assert_eq!(evidence(&store, &id)?, bytes);
        assert!(evidence(&store, &"0".repeat(64)).is_err());
        fs::write(store.join(format!("{id}.evidence")), b"tampered")?;
        assert!(evidence(&store, &id).is_err());
        assert!(put_evidence(&store, &bytes).is_err());
        fs::write(bundle.join(file), &bytes)?;
        let digest = put(&store, &bundle)?;
        assert_eq!(put(&store, &bundle)?, digest);
        assert_eq!(artifact::bundle_digest(&bundle)?, digest);
        fs::remove_dir_all(bundle)?;
        fetch(&store, &digest, &output)?;
        assert_eq!(fs::read(output.join(file))?, bytes);
        assert!(fetch(&store, &digest, &output).is_err());
        let bad = dir.join("bad");
        fs::write(store.join(&digest).join(file), b"changed")?;
        assert!(fetch(&store, &digest, &bad).is_err());
        assert!(fetch(&store, &"0".repeat(64), &bad).is_err());
        assert!(fetch(&store, "../source", &bad).is_err());
        assert!(!bad.exists());
        Ok(())
    }
}
