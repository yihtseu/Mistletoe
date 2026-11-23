use std::path::{Path, PathBuf};
use std::process::Command;

use protocol::research::merkle;
use protocol::{Error, Result};
use sha2::{Digest, Sha256};

/// Domain separator binding environment digests to the verifier engine.
pub const ENVIRONMENT_DOMAIN: &[u8] = b"federated-core/verifier/environment/v1";

/// A detected Lean toolchain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Toolchain {
    /// Resolved path of the `lean` executable.
    pub lean: PathBuf,
    /// Toolchain name, `lean`.
    pub name: String,
    /// Parsed semantic version, e.g. `4.36.0`.
    pub version: String,
}

impl Toolchain {
    /// Detect the `lean` executable on `PATH` and parse `lean --version`.
    pub fn detect() -> Result<Toolchain> {
        Self::detect_at(find_on_path("lean").unwrap_or_else(|| PathBuf::from("lean")))
    }

    /// Detect a specific `lean` executable, pinning a second, heterogeneous
    /// toolchain (for example another elan-installed version) as an
    /// independent verifier environment.
    pub fn detect_at(lean: PathBuf) -> Result<Toolchain> {
        let output = Command::new(&lean)
            .arg("--version")
            .output()
            .map_err(|cause| Error::protocol(format!("failed to run `lean --version`: {cause}")))?;
        if !output.status.success() {
            return Err(Error::protocol(format!(
                "`lean --version` exited with {}",
                output.status
            )));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let version = parse_version(&text)
            .ok_or_else(|| Error::protocol("could not parse `lean --version` output"))?;
        Ok(Toolchain {
            lean,
            name: "lean".to_string(),
            version,
        })
    }

    /// Deterministic digest of the verification environment: SHA-256 over the
    /// framed fields (toolchain name, toolchain version, target OS, target
    /// architecture) under [`ENVIRONMENT_DOMAIN`], using
    /// `protocol::research::merkle::frame` length-prefix framing.
    pub fn environment_digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(ENVIRONMENT_DOMAIN);
        for field in [
            self.name.as_str(),
            self.version.as_str(),
            std::env::consts::OS,
            std::env::consts::ARCH,
        ] {
            merkle::frame(&mut hasher, field.as_bytes());
        }
        merkle::hex(hasher.finalize())
    }
}

/// Parse the version out of `Lean (version 4.36.0, ...)`.
fn parse_version(text: &str) -> Option<String> {
    let index = text.find("version ")?;
    let rest = &text[index + "version ".len()..];
    let end = rest.find([',', ')']).unwrap_or(rest.len());
    let version = rest[..end].trim();
    if version.is_empty() {
        None
    } else {
        Some(version.to_string())
    }
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_parses_the_installed_toolchain() {
        let toolchain = Toolchain::detect().expect("lean is installed via elan");
        assert_eq!(toolchain.name, "lean");
        assert!(
            toolchain
                .version
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.'),
            "unexpected version: {}",
            toolchain.version
        );
        assert!(toolchain.version.starts_with(|c: char| c.is_ascii_digit()));
        let run = Command::new(&toolchain.lean)
            .arg("--version")
            .output()
            .expect("lean runs");
        assert!(run.status.success());
        assert!(String::from_utf8_lossy(&run.stdout).contains(toolchain.version.as_str()));
    }

    #[test]
    fn environment_digest_is_stable_lowercase_hex() {
        let toolchain = Toolchain::detect().expect("lean is installed via elan");
        let digest = toolchain.environment_digest();
        assert_eq!(digest.len(), 64);
        assert!(
            digest
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_eq!(digest, toolchain.environment_digest());
        let other = Toolchain {
            lean: toolchain.lean.clone(),
            name: "lean".to_string(),
            version: "0.0.0-test".to_string(),
        };
        assert_ne!(digest, other.environment_digest());
    }
}
