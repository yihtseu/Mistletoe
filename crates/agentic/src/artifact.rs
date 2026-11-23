//! Deterministic Merkle digests over local research bundles.
//!
//! Digest encoding, versioned and domain-separated so the encodings can never
//! collide:
//!
//! ```text
//! frame(x)             = u64be(len(x)) || x
//! leaf(path, content)  = sha256(LEAF_DOMAIN || frame(path) || frame(content))
//! node(left, right)    = sha256(NODE_DOMAIN || left || right)
//! ```
//!
//! Only relative paths and file contents feed the digest: no filesystem
//! metadata, modification times, permissions, or names outside the bundle
//! root. Relative paths use `/` separators and are sorted as raw bytes before
//! hashing. Each level pairs adjacent nodes left-to-right and duplicates the
//! last node when a level has an odd count, so a single-file bundle's root is
//! that file's leaf hash.
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};

const LEAF_DOMAIN: &[u8] = b"federated-core/research/merkle/leaf/v1";
const NODE_DOMAIN: &[u8] = b"federated-core/research/merkle/node/v1";
const COMMITMENT_DOMAIN: &[u8] = b"federated-core/research/author-commitment/v1";
const MAX_BUNDLE_FILES: usize = 65_536;
const MAX_BUNDLE_BYTES: u64 = 1 << 30;

fn frame(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn hex(digest: impl AsRef<[u8]>) -> String {
    digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn leaf(path: &str, content: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(LEAF_DOMAIN);
    frame(&mut hasher, path.as_bytes());
    frame(&mut hasher, content);
    hasher.finalize().into()
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(NODE_DOMAIN);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn collect(dir: &Path, prefix: &str, files: &mut Vec<(String, PathBuf)>) -> Result<u64> {
    let mut total = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Error::protocol("bundle paths must be valid UTF-8"))?;
        let relative = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if file_type.is_symlink() {
            return Err(Error::protocol(format!(
                "bundle must not contain symbolic links: {relative}"
            )));
        }
        if file_type.is_dir() {
            total = total
                .checked_add(collect(&entry.path(), &relative, files)?)
                .ok_or(Error::Capacity)?;
            continue;
        }
        if !file_type.is_file() {
            return Err(Error::protocol(format!(
                "bundle contains a non-regular file: {relative}"
            )));
        }
        if files.len() >= MAX_BUNDLE_FILES {
            return Err(Error::Capacity);
        }
        let size = entry.metadata()?.len();
        total = total.checked_add(size).ok_or(Error::Capacity)?;
        if total > MAX_BUNDLE_BYTES {
            return Err(Error::Capacity);
        }
        files.push((relative, entry.path()));
    }
    Ok(total)
}

/// Merkle root of every regular file under `bundle`, as lowercase hex.
pub fn bundle_digest(bundle: &Path) -> Result<String> {
    if !bundle.is_dir() {
        return Err(Error::protocol("bundle must be a directory"));
    }
    let mut files = Vec::new();
    collect(bundle, "", &mut files)?;
    if files.is_empty() {
        return Err(Error::protocol("bundle contains no files"));
    }
    files.sort();
    let mut level: Vec<[u8; 32]> = Vec::with_capacity(files.len());
    for (relative, absolute) in &files {
        let content = fs::read(absolute)?;
        level.push(leaf(relative, &content));
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            next.push(match pair {
                [left, right] => node(left, right),
                [single] => node(single, single),
                _ => return Err(Error::Denied),
            });
        }
        level = next;
    }
    let Some(root) = level.pop() else {
        return Err(Error::Denied);
    };
    Ok(hex(root))
}

/// Digest-shaped commitment binding an artifact to the local signing identity
/// without exposing key material; the same encoding backs later anonymous
/// claims through zero-knowledge proofs.
pub fn author_commitment(signer: &str, artifact_id: &str, content_digest: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(COMMITMENT_DOMAIN);
    frame(&mut hasher, signer.as_bytes());
    frame(&mut hasher, artifact_id.as_bytes());
    frame(&mut hasher, content_digest.as_bytes());
    hex(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    fn write_file(root: &Path, relative: &str, content: &[u8]) -> Result<()> {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?
            .write_all(content)?;
        Ok(())
    }

    fn expected_leaf(path: &str, content: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(LEAF_DOMAIN);
        hasher.update((path.len() as u64).to_be_bytes());
        hasher.update(path.as_bytes());
        hasher.update((content.len() as u64).to_be_bytes());
        hasher.update(content);
        hasher.finalize().into()
    }

    fn expected_node(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(NODE_DOMAIN);
        hasher.update(left);
        hasher.update(right);
        hasher.finalize().into()
    }

    #[test]
    fn digest_depends_only_on_paths_and_contents() -> Result<()> {
        let first = tempfile::tempdir()?;
        write_file(first.path(), "zeta/last.txt", b"omega")?;
        write_file(first.path(), "alpha.txt", b"first")?;
        let before = bundle_digest(first.path())?;
        fs::OpenOptions::new()
            .write(true)
            .open(first.path().join("alpha.txt"))?
            .write_all(b"first")?;
        // Permission and timestamp changes never enter the digest.
        fs::set_permissions(
            first.path().join("alpha.txt"),
            fs::Permissions::from_mode(0o644),
        )?;
        assert_eq!(bundle_digest(first.path())?, before);

        let second = tempfile::tempdir()?;
        write_file(second.path(), "alpha.txt", b"first")?;
        write_file(second.path(), "zeta/last.txt", b"omega")?;
        assert_eq!(bundle_digest(second.path())?, before);
        Ok(())
    }

    #[test]
    fn digest_tracks_paths_and_contents() -> Result<()> {
        let bundle = tempfile::tempdir()?;
        write_file(bundle.path(), "data/a.csv", b"1,2,3")?;
        write_file(bundle.path(), "data/b.csv", b"4,5,6")?;
        let original = bundle_digest(bundle.path())?;

        write_file(bundle.path(), "data/c.csv", b"7,8,9")?;
        assert_ne!(bundle_digest(bundle.path())?, original);
        fs::remove_file(bundle.path().join("data/c.csv"))?;

        fs::OpenOptions::new()
            .write(true)
            .open(bundle.path().join("data/b.csv"))?
            .write_all(b"4,5,7")?;
        assert_ne!(bundle_digest(bundle.path())?, original);
        Ok(())
    }

    #[test]
    fn single_file_root_is_the_leaf_hash() -> Result<()> {
        let bundle = tempfile::tempdir()?;
        write_file(bundle.path(), "paper/lemma_1.txt", b"statement")?;
        let leaf = expected_leaf("paper/lemma_1.txt", b"statement");
        assert_eq!(bundle_digest(bundle.path())?, hex(leaf));
        Ok(())
    }

    #[test]
    fn odd_levels_duplicate_the_last_node() -> Result<()> {
        let bundle = tempfile::tempdir()?;
        write_file(bundle.path(), "a.txt", b"a")?;
        write_file(bundle.path(), "b.txt", b"b")?;
        write_file(bundle.path(), "c.txt", b"c")?;
        let a = expected_leaf("a.txt", b"a");
        let b = expected_leaf("b.txt", b"b");
        let c = expected_leaf("c.txt", b"c");
        let expected = expected_node(expected_node(a, b), expected_node(c, c));
        assert_eq!(bundle_digest(bundle.path())?, hex(expected));
        Ok(())
    }

    #[test]
    fn empty_bundle_and_symlinks_are_rejected() -> Result<()> {
        let empty = tempfile::tempdir()?;
        assert!(bundle_digest(empty.path()).is_err());
        let linked = tempfile::tempdir()?;
        write_file(linked.path(), "target.txt", b"content")?;
        std::os::unix::fs::symlink("target.txt", linked.path().join("link.txt"))?;
        assert!(bundle_digest(linked.path()).is_err());
        Ok(())
    }

    #[test]
    fn author_commitment_binds_signer_artifact_and_digest() {
        let signer = "signer-peer";
        let artifact = "artifact-a";
        let content = protocol::digest(b"content");
        let commitment = author_commitment(signer, artifact, &content);
        assert_eq!(commitment.len(), 64);
        assert_eq!(commitment, author_commitment(signer, artifact, &content));
        assert_ne!(
            commitment,
            author_commitment("other-peer", artifact, &content)
        );
        assert_ne!(
            commitment,
            author_commitment(signer, "artifact-b", &content)
        );
        assert_ne!(
            commitment,
            author_commitment(signer, artifact, &protocol::digest(b"other"))
        );
    }
}
