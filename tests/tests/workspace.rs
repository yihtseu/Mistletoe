use serde_json::Value;
use std::{collections::BTreeSet, process::Command};

#[test]
fn workspace_preserves_library_and_execution_boundaries() -> Result<(), Box<dyn std::error::Error>>
{
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--locked", "--no-deps", "--format-version", "1"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: Value = serde_json::from_slice(&output.stdout)?;
    let packages = metadata["packages"]
        .as_array()
        .ok_or("missing workspace packages")?;
    let members: BTreeSet<_> = packages.iter().filter_map(|p| p["name"].as_str()).collect();
    for package in packages {
        let name = package["name"].as_str().ok_or("missing package name")?;
        assert_eq!(package["version"], env!("CARGO_PKG_VERSION"), "{name}");
        if name == "mistletoe-mcp" {
            assert_eq!(package["features"]["default"], serde_json::json!([]));
            let forwarding: BTreeSet<_> = package["features"]["forwarding"]
                .as_array()
                .ok_or("missing MCP forwarding feature")?
                .iter()
                .filter_map(Value::as_str)
                .collect();
            assert_eq!(forwarding, BTreeSet::from(["dep:node", "dep:client"]));
        }
        for dependency in package["dependencies"]
            .as_array()
            .ok_or("missing dependencies")?
        {
            let dep = dependency["name"]
                .as_str()
                .ok_or("missing dependency name")?;
            assert_eq!(
                dependency["path"].is_string(),
                members.contains(dep),
                "{name} must resolve workspace dependencies locally: {dep}"
            );
            if dependency["kind"] == "dev" {
                continue;
            }
            assert_ne!(dep, "mistletoe-agentic", "{name} depends on the executable");
            let permitted = match name {
                "mistletoe-federation" => matches!(
                    dep,
                    "mistletoe-protocol"
                        | "mistletoe-identity"
                        | "mistletoe-state"
                        | "mistletoe-journal"
                        | "mistletoe-node"
                        | "mistletoe-authority"
                        | "mistletoe-events"
                        | "tokio"
                        | "anyhow"
                        | "serde"
                        // Signed routing envelopes and libp2p stream shutdown.
                        | "serde_json"
                        | "futures"
                ),
                "mistletoe-mcp" => match dep {
                    "mistletoe-node" | "mistletoe-client" => dependency["optional"] == true,
                    "mistletoe-protocol" | "mistletoe-identity" | "serde_json" | "thiserror" => {
                        true
                    }
                    _ => false,
                },
                "mistletoe-protocol" | "mistletoe-state" | "mistletoe-identity" => {
                    !matches!(
                        dep,
                        "tokio"
                            | "async-std"
                            | "smol"
                            | "libp2p"
                            | "reqwest"
                            | "hyper"
                            | "rand"
                            | "getrandom"
                    ) && (!members.contains(dep)
                        || matches!(dep, "mistletoe-protocol" | "mistletoe-identity"))
                }
                _ => true,
            };
            assert!(permitted, "unexpected dependency from {name} to {dep}");
        }
    }
    Ok(())
}
