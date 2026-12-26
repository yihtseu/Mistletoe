//! One WAL per checkpoint. Only the final incomplete frame may be discarded.
//! Each checksum covers the preceding checksum, starting at the checkpoint digest.
use crate::{Error, Result, protocol::digest};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::File,
    io::{Read, Seek, Write},
    path::Path,
};

const MAX_RECORD: usize = 64 * 1024 * 1024;
const DIGEST_LEN: usize = 64;

pub(super) struct Wal {
    file: File,
    head: String,
    failed: bool,
}

impl Wal {
    pub(super) fn new(file: File, head: String) -> Self {
        Self {
            file,
            head,
            failed: false,
        }
    }

    pub(super) fn replay<T: DeserializeOwned>(
        &mut self,
        mut apply: impl FnMut(T) -> Result<()>,
    ) -> Result<()> {
        let end = self.file.metadata()?.len();
        loop {
            let start = self.file.stream_position()?;
            if start == end {
                return Ok(());
            }
            if end - start < 8 {
                return self.repair_tail(start);
            }
            let mut size = [0; 4];
            let mut inverse = [0; 4];
            self.file.read_exact(&mut size)?;
            self.file.read_exact(&mut inverse)?;
            let len = u32::from_be_bytes(size);
            if len != !u32::from_be_bytes(inverse) || len as usize > MAX_RECORD {
                return Err(Error::protocol("invalid WAL length"));
            }
            if end - start < 8 + u64::from(len) + DIGEST_LEN as u64 {
                return self.repair_tail(start);
            }
            let mut bytes = self.head.as_bytes().to_vec();
            bytes.resize(DIGEST_LEN + len as usize, 0);
            self.file.read_exact(&mut bytes[DIGEST_LEN..])?;
            let mut expected = [0; DIGEST_LEN];
            self.file.read_exact(&mut expected)?;
            self.head = digest(&bytes);
            if self.head.as_bytes() != expected {
                return Err(Error::protocol("invalid WAL checksum"));
            }
            apply(serde_json::from_slice(&bytes[DIGEST_LEN..]).map_err(Error::protocol)?)?;
        }
    }
    fn repair_tail(&mut self, start: u64) -> Result<()> {
        self.file.set_len(start)?;
        self.file.sync_all()?;
        self.file.seek(std::io::SeekFrom::Start(start))?;
        Ok(())
    }
    pub(super) fn append(&mut self, value: &impl Serialize) -> Result<()> {
        if self.failed {
            return Err(Error::protocol("reopen store after WAL write failure"));
        }
        let mut bytes = self.head.as_bytes().to_vec();
        serde_json::to_writer(&mut bytes, value).map_err(Error::protocol)?;
        let len = bytes.len() - DIGEST_LEN;
        if len > MAX_RECORD {
            return Err(Error::Capacity);
        }
        let checksum = digest(&bytes);
        let len = len as u32;
        self.failed = true;
        self.file.write_all(&len.to_be_bytes())?;
        self.file.write_all(&(!len).to_be_bytes())?;
        self.file.write_all(&bytes[DIGEST_LEN..])?;
        self.file.write_all(checksum.as_bytes())?;
        self.file.sync_data()?;
        self.head = checksum;
        self.failed = false;
        Ok(())
    }
}

pub(super) fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub(super) fn persist(path: &Path, data: &[u8]) -> Result<File> {
    let mut file = tempfile::NamedTempFile::new_in(parent(path))?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    Ok(file.persist(path).map_err(|e| e.error)?)
}

pub(super) fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(parent(path))?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
