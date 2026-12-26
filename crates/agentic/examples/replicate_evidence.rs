//! Copy one raw evidence digest between explicitly configured voters.
//! See docs/evidence-replication.md for trust and retention requirements.
use agentic::{Result, bridge::Bridge, config, content, replication};
use clap::Parser;
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Parser)]
enum Operation {
    /// Publish one reviewed object from an existing local evidence store.
    Publish {
        store: PathBuf,
        target: PathBuf,
        digest: String,
    },
    /// Copy between two voter endpoints and verify the destination.
    Copy {
        source: PathBuf,
        target: PathBuf,
        digest: String,
    },
    /// Import one object into a local store for offline verification.
    Fetch {
        source: PathBuf,
        store: PathBuf,
        digest: String,
    },
}

fn client(path: &Path) -> Result<Bridge> {
    Bridge::new(config::read_json(path)?)
}

#[tokio::main]
async fn main() -> Result<()> {
    let (digest, bytes) = match Operation::parse() {
        Operation::Publish {
            store,
            target,
            digest,
        } => {
            let data = content::evidence(&store, &digest)?;
            replication::write(&client(&target)?, &data).await?;
            (digest, data.len())
        }
        Operation::Copy {
            source,
            target,
            digest,
        } => {
            let size =
                replication::replicate(&client(&source)?, &client(&target)?, &digest).await?;
            (digest, size)
        }
        Operation::Fetch {
            source,
            store,
            digest,
        } => {
            config::private_dir(&store)?;
            let data = replication::read(&client(&source)?, &digest).await?;
            content::put_evidence(&store, &data)?;
            (digest, data.len())
        }
    };
    println!("{}", json!({"digest":digest,"bytes":bytes}));
    Ok(())
}
