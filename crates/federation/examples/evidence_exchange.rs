//! One operator-authorized exchange of an evidence digest. See docs/evidence-exchange.md.
use federation::{
    Error, Identity, Namespace, NodeConfig, Result,
    routing::{Delivery, PROTOCOL, Payload, Router},
};
use identity::PublicKey;
use journal::journal::now_ms;
use node::Node;
use protocol::{digest, validate_digest};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    organization: String,
    genesis: String,
    key_file: PathBuf,
    listen: String,
    remote_genesis: String,
    #[serde(with = "protocol::base64_pad")]
    remote_public_key: Vec<u8>,
    expires_ms: u64,
    operation: String,
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Send {
        addresses: Vec<String>,
        digest: String,
    },
    Receive {
        inbox: PathBuf,
    },
}

#[derive(Serialize)]
struct Entry<'a> {
    source: &'a str,
    target: &'a str,
    operation: &'a str,
    digest: &'a str,
}

impl Entry<'_> {
    // A retry after restart may be acknowledged again. A different digest
    // for this source, destination and operation must never replace the first.
    fn commit(&self, inbox: &Path) -> Result<()> {
        let name = digest(
            &serde_json::to_vec(&(self.source, self.target, self.operation))
                .map_err(Error::protocol)?,
        );
        let path = inbox.join(format!("{name}.json"));
        let bytes = serde_json::to_vec(self).map_err(Error::protocol)?;
        let mut staged = tempfile::NamedTempFile::new_in(inbox)?;
        staged.write_all(&bytes)?;
        staged.as_file().sync_all()?;
        match staged.persist_noclobber(&path) {
            Ok(_) => {}
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
                let metadata = path.symlink_metadata()?;
                if !metadata.is_file()
                    || metadata.len() != bytes.len() as u64
                    || fs::read(path)? != bytes
                {
                    return Err(Error::Conflict);
                }
            }
            Err(e) => return Err(e.error.into()),
        }
        fs::File::open(inbox)?.sync_all()?;
        Ok(())
    }
}

impl Config {
    fn router(&self, key: &Identity) -> Result<Router> {
        validate_digest(&self.operation)?;
        let mut router = Router::new(self.genesis.clone(), key.clone())?;
        router.pin(
            self.remote_genesis.clone(),
            PublicKey::from_bytes(&self.remote_public_key)?,
            self.expires_ms,
        )?;
        match &self.action {
            Action::Send { addresses, digest } => {
                validate_digest(digest)?;
                if addresses.is_empty() {
                    return Err(Error::Denied);
                }
                router.cache(
                    &self.remote_genesis,
                    addresses
                        .iter()
                        .map(|a| a.parse().map_err(Error::protocol))
                        .collect::<Result<_>>()?,
                )?;
            }
            Action::Receive { inbox } => {
                let metadata = inbox.symlink_metadata()?;
                if !metadata.is_dir() {
                    return Err(Error::Denied);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if metadata.permissions().mode() & 0o077 != 0 {
                        return Err(Error::Denied);
                    }
                }
            }
        }
        Ok(router)
    }

    async fn exchange(&self, node: &Node, mut router: Router) -> Result<Delivery> {
        match &self.action {
            Action::Send { digest, .. } => {
                router
                    .send(
                        node,
                        &self.remote_genesis,
                        Payload::Evidence {
                            operation: self.operation.clone(),
                            digest: digest.clone(),
                        },
                    )
                    .await
            }
            Action::Receive { inbox } => {
                let peer = PublicKey::from_bytes(&self.remote_public_key)?.to_peer_id();
                let mut incoming = node.accept_protocol(PROTOCOL)?;
                eprintln!("Listening on {:?}", node.addresses());
                loop {
                    let (sender, stream) = incoming.next().await.ok_or(Error::Stopped)?;
                    if sender != peer {
                        continue;
                    }
                    return router
                        .receive(sender, stream, |source, payload| {
                            let Payload::Evidence { operation, digest } = payload else {
                                return Err(Error::Denied);
                            };
                            if operation != &self.operation {
                                return Err(Error::Denied);
                            }
                            Entry {
                                source,
                                target: &self.genesis,
                                operation,
                                digest,
                            }
                            .commit(inbox)
                        })
                        .await;
                }
            }
        }
    }

    async fn run(self) -> Result<Delivery> {
        let key = Identity::load(&self.key_file)?;
        let router = self.router(&key)?;
        let mut network = NodeConfig::new(Namespace::new(&self.organization, 1)?);
        network.listen = vec![self.listen.parse().map_err(Error::protocol)?];
        let node = Node::start(key, network).await?;
        let remaining = Duration::from_millis(self.expires_ms.saturating_sub(now_ms()?));
        let outcome = tokio::time::timeout(remaining, self.exchange(&node, router)).await;
        node.shutdown().await?;
        outcome.map_err(|_| Error::Timeout)?
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or_else(|| Error::protocol("expected a trusted local configuration file"))?;
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(16_385).read_to_end(&mut bytes)?;
    if bytes.len() > 16_384 {
        return Err(Error::Capacity);
    }
    let config: Config = serde_json::from_slice(&bytes).map_err(Error::protocol)?;
    println!(
        "{}",
        serde_json::to_string(&config.run().await?).map_err(Error::protocol)?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(name: &str, key: &Identity, remote: &Identity, inbox: &Path) -> Result<Config> {
        let key_file = inbox.join(format!("{name}.key"));
        key.save_new(&key_file)?;
        Ok(Config {
            organization: name.into(),
            genesis: digest(name.as_bytes()),
            key_file,
            listen: "/ip4/127.0.0.1/tcp/0".into(),
            remote_genesis: digest(if name == "alpha" {
                b"beta".as_slice()
            } else {
                b"alpha".as_slice()
            }),
            remote_public_key: remote.public_key().to_bytes(),
            expires_ms: now_ms()? + 60_000,
            operation: digest(b"expected operation"),
            action: Action::Receive {
                inbox: inbox.to_path_buf(),
            },
        })
    }

    #[tokio::test]
    async fn independent_gateways_replay_across_restart_and_reject_conflicts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        }
        let (a, b) = (Identity::generate(), Identity::generate());
        let mut send = config("alpha", &a, &b, dir.path())?;
        let mut receive = config("beta", &b, &a, dir.path())?;
        for (round, content) in ["first", "first", "conflicting", "unexpected"]
            .into_iter()
            .enumerate()
        {
            let mut network = NodeConfig::new(Namespace::new("beta", 1)?);
            network.listen = vec![receive.listen.parse().map_err(Error::protocol)?];
            let node = Node::start(b.clone(), network).await?;
            let router = receive.router(&b)?;
            send.action = Action::Send {
                addresses: node.addresses().iter().map(ToString::to_string).collect(),
                digest: digest(content.as_bytes()),
            };
            if round == 3 {
                send.operation = digest(b"other operation");
            }
            let mut client = NodeConfig::new(Namespace::new("alpha", 1)?);
            client.listen = vec![send.listen.parse().map_err(Error::protocol)?];
            let sender = Node::start(a.clone(), client).await?;
            let (received, sent) = tokio::time::timeout(Duration::from_secs(15), async {
                let dispatch = send.exchange(&sender, send.router(&a)?);
                Ok::<_, Error>(tokio::join!(biased; receive.exchange(&node, router), dispatch))
            })
            .await
            .map_err(|_| Error::Timeout)??;
            if round < 2 {
                assert_eq!(received?, Delivery::Accepted);
                assert_eq!(sent?, Delivery::Accepted);
            } else {
                assert!(sent.is_err());
                if round == 2 {
                    assert!(matches!(received, Err(Error::Conflict)));
                } else {
                    assert!(matches!(received, Err(Error::Denied)));
                }
            }
            node.shutdown().await?;
            sender.shutdown().await?;
        }
        let records = fs::read_dir(dir.path())?.collect::<std::io::Result<Vec<_>>>()?;
        let files: Vec<_> = records
            .into_iter()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
            .collect();
        assert_eq!(files.len(), 1);
        let entry: serde_json::Value =
            serde_json::from_slice(&fs::read(&files[0])?).map_err(Error::protocol)?;
        assert_eq!(entry["digest"], digest(b"first"));
        assert_eq!(entry["operation"], receive.operation);
        receive.expires_ms = now_ms()?;
        assert!(receive.router(&b).is_err());
        Ok(())
    }
}
