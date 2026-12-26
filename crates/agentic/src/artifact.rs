//! Deterministic Merkle digests over local research bundles.
//!
//! The digest encoding lives in `protocol::research::merkle` and is shared
//! with upstream verifier services; this module adds filesystem collection
//! with symlink, file-count, and size guards. Only relative paths and file
//! contents feed the digest: no filesystem metadata, modification times,
//! permissions, or names outside the bundle root.
use crate::{Error, Result};
use protocol::research::merkle;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

const MAX_BUNDLE_FILES: usize = 65_536;
const MAX_BUNDLE_BYTES: u64 = 1 << 30;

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
    read_bundle(bundle, None)
}

/// When staging a bundle, hash exactly the bytes copied to the private directory.
pub(crate) fn read_bundle(bundle: &Path, stage: Option<&Path>) -> Result<String> {
    if !bundle.symlink_metadata()?.is_dir() {
        return Err(Error::protocol("bundle must be a directory"));
    }
    let mut files = Vec::new();
    if collect(bundle, "", &mut files)? > MAX_BUNDLE_BYTES {
        return Err(Error::Capacity);
    }
    if files.is_empty() {
        return Err(Error::protocol("bundle contains no files"));
    }
    files.sort();
    let mut contents = Vec::with_capacity(files.len());
    let mut remaining = MAX_BUNDLE_BYTES;
    for (relative, absolute) in &files {
        use std::io::Read;
        let mut bytes = Vec::new();
        fs::File::open(absolute)?
            .take(remaining + 1)
            .read_to_end(&mut bytes)?;
        remaining = remaining
            .checked_sub(bytes.len() as u64)
            .ok_or(Error::Capacity)?;
        if let Some(root) = stage {
            let target = root.join(relative);
            let parent = target.parent().ok_or(Error::Denied)?;
            fs::create_dir_all(parent)?;
            let mut file = fs::File::create_new(&target)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            for dir in parent.ancestors() {
                fs::File::open(dir)?.sync_all()?;
                if dir == root {
                    break;
                }
            }
        }
        contents.push((relative.clone(), bytes));
    }
    merkle::root(
        contents
            .iter()
            .map(|(path, content)| (path.as_str(), content.as_slice())),
    )
    .ok_or(Error::Denied)
}

pub fn create_nonce(path: &Path) -> Result<String> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    let nonce = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    file.write_all(nonce.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path).map_err(Error::protocol)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;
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
        merkle::leaf(path, content)
    }

    fn expected_node(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
        merkle::node(&left, &right)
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
        assert_eq!(bundle_digest(bundle.path())?, merkle::hex(leaf));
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
        assert_eq!(bundle_digest(bundle.path())?, merkle::hex(expected));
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
}
