use std::{fs, io::Write, path::Path, sync::Arc};

use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes, Signer, Verifier},
};
use libp2p_identity::{Keypair, PeerId};
use protocol::{ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES};
use sha2::{Digest, Sha256};

use crate::{Error, Result};

const KEY_FILE_MAGIC: [u8; 4] = *b"ML65";
const KEY_FILE_BYTES: usize = KEY_FILE_MAGIC.len() + 32;
const PEER_ID_DOMAIN: &[u8] = b"mistletoe/ml-dsa-65-peer/v1\0";
const TRANSPORT_SEED_DOMAIN: &[u8] = b"mistletoe/libp2p-transport/v1\0";
const TRANSPORT_BIND_DOMAIN: &[u8] = b"mistletoe/p2p-transport-bind/v1\0";

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn peer_id_for_public_key(bytes: &[u8; ML_DSA_65_PUBLIC_KEY_BYTES]) -> Result<PeerId> {
    let digest = sha256(&[PEER_ID_DOMAIN, bytes]);
    let mut multihash = [0u8; 34];
    multihash[0] = 0x12; // sha2-256
    multihash[1] = 32;
    multihash[2..].copy_from_slice(&digest);
    PeerId::from_bytes(&multihash).map_err(|e| Error::Identity(e.to_string()))
}

/// FIPS 204 ML-DSA-65 public key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey {
    bytes: [u8; ML_DSA_65_PUBLIC_KEY_BYTES],
    peer_id: PeerId,
}

impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let raw: [u8; ML_DSA_65_PUBLIC_KEY_BYTES] = bytes
            .try_into()
            .map_err(|_| Error::Identity("invalid ML-DSA-65 public key length".into()))?;
        ml_dsa_65::PublicKey::try_from_bytes(raw)
            .map_err(|e| Error::Identity(format!("invalid ML-DSA-65 public key: {e}")))?;
        let peer_id = peer_id_for_public_key(&raw)?;
        Ok(Self {
            bytes: raw,
            peer_id,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.to_vec()
    }

    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_PUBLIC_KEY_BYTES] {
        &self.bytes
    }

    pub fn to_peer_id(&self) -> PeerId {
        self.peer_id
    }

    pub fn verify(&self, payload: &[u8], signature: &[u8]) -> bool {
        let Ok(sig) = <[u8; ML_DSA_65_SIGNATURE_BYTES]>::try_from(signature) else {
            return false;
        };
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(self.bytes) else {
            return false;
        };
        pk.verify(payload, &sig, &[])
    }
}

/// Device identity backed by FIPS 204 ML-DSA-65.
/// Never implements Debug or serializes private material implicitly.
#[derive(Clone)]
pub struct Identity {
    seed: [u8; 32],
    signing: Arc<ml_dsa_65::PrivateKey>,
    public: PublicKey,
    transport: Keypair,
}

impl Identity {
    pub fn from_seed(seed: [u8; 32]) -> Result<Self> {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        let public = PublicKey::from_bytes(&pk.into_bytes())?;
        let mut transport_seed = sha256(&[TRANSPORT_SEED_DOMAIN, &seed]);
        let transport = Keypair::ed25519_from_bytes(&mut transport_seed)
            .map_err(|e| Error::Identity(e.to_string()))?;
        Ok(Self {
            seed,
            signing: Arc::new(sk),
            public,
            transport,
        })
    }

    pub fn generate() -> Self {
        let random = libp2p_identity::ed25519::Keypair::generate();
        let mut seed = [0u8; 32];
        seed.copy_from_slice(random.secret().as_ref());
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        let bytes = pk.into_bytes();
        let digest = sha256(&[PEER_ID_DOMAIN, &bytes]);
        let mut multihash = [0u8; 34];
        multihash[0] = 0x12;
        multihash[1] = 32;
        multihash[2..].copy_from_slice(&digest);
        let peer_id = PeerId::from_bytes(&multihash)
            .unwrap_or_else(|_| Keypair::generate_ed25519().public().to_peer_id());
        let mut transport_seed = sha256(&[TRANSPORT_SEED_DOMAIN, &seed]);
        let transport = Keypair::ed25519_from_bytes(&mut transport_seed)
            .unwrap_or_else(|_| Keypair::generate_ed25519());
        Self {
            seed,
            signing: Arc::new(sk),
            public: PublicKey { bytes, peer_id },
            transport,
        }
    }

    pub fn sign(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let signature = self
            .signing
            .try_sign_with_seed(&[0u8; 32], payload, &[])
            .map_err(|e| Error::Identity(e.to_string()))?;
        Ok(signature.to_vec())
    }

    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    /// Canonical ML-DSA-65 device peer ID.
    pub fn peer_id(&self) -> PeerId {
        self.public.to_peer_id()
    }

    /// Transport-only libp2p peer ID used for underlying Noise channel addressing.
    pub fn transport_peer_id(&self) -> PeerId {
        self.transport.public().to_peer_id()
    }

    /// Transfers ownership of the transport-only keypair to the libp2p swarm.
    pub fn into_transport_keypair(self) -> Keypair {
        self.transport
    }

    /// Signs a binding between this ML-DSA-65 identity and an active libp2p transport connection.
    pub fn sign_transport_binding(
        &self,
        local_transport: PeerId,
        remote_transport: PeerId,
    ) -> Result<(PublicKey, Vec<u8>)> {
        let payload = transport_binding_payload(local_transport, remote_transport);
        let signature = self.sign(&payload)?;
        Ok((self.public_key(), signature))
    }

    /// Explicit secret export for OS-backed encrypted storage. The caller must
    /// protect and erase this buffer; never log or send it over the network.
    pub fn export_secret(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(KEY_FILE_BYTES);
        out.extend_from_slice(&KEY_FILE_MAGIC);
        out.extend_from_slice(&self.seed);
        Ok(out)
    }

    /// Import a bounded secret from an unlocked OS credential store.
    pub fn import_secret(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != KEY_FILE_BYTES || bytes[..KEY_FILE_MAGIC.len()] != KEY_FILE_MAGIC {
            return Err(Error::Identity("invalid ML-DSA-65 key format".into()));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes[KEY_FILE_MAGIC.len()..]);
        Self::from_seed(seed)
    }

    /// Load an existing identity. Corrupt keys are never silently regenerated.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() || metadata.len() > 4096 {
            return Err(Error::Identity("expected a small regular key file".into()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(Error::Identity(
                    "key file must be private (chmod 600)".into(),
                ));
            }
        }
        Self::import_secret(&fs::read(path)?)
    }

    /// Atomically creates a new key; never overwrites an existing file.
    /// On Windows, place this file in a directory protected by the user's ACL.
    pub fn save_new(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&self.export_secret()?)?;
        file.as_file().sync_all()?;
        file.persist_noclobber(path)
            .map_err(|e| Error::Io(e.error))?;
        Ok(())
    }
}

fn transport_binding_payload(signer_transport: PeerId, peer_transport: PeerId) -> Vec<u8> {
    let mut payload = Vec::with_capacity(TRANSPORT_BIND_DOMAIN.len() + 80);
    payload.extend_from_slice(TRANSPORT_BIND_DOMAIN);
    payload.extend_from_slice(&signer_transport.to_bytes());
    payload.push(0);
    payload.extend_from_slice(&peer_transport.to_bytes());
    payload
}

/// Verify an ML-DSA-65 binding proving a remote libp2p transport peer owns the claimed identity.
pub fn verify_transport_binding(
    remote_transport: PeerId,
    local_transport: PeerId,
    public_key: &[u8],
    signature: &[u8],
) -> Result<PeerId> {
    let key = PublicKey::from_bytes(public_key)?;
    let payload = transport_binding_payload(remote_transport, local_transport);
    if !key.verify(&payload, signature) {
        return Err(Error::Denied);
    }
    Ok(key.to_peer_id())
}

/// Verify an ML-DSA-65 signature against a claimed device peer ID and public key.
pub fn verify_device_signature(
    device: &str,
    public_key: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<()> {
    let key = PublicKey::from_bytes(public_key)?;
    if key.to_peer_id().to_string() != device || !key.verify(payload, signature) {
        return Err(Error::Denied);
    }
    Ok(())
}
