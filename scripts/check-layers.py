#!/usr/bin/env python3
"""Reject platform dependency cycles and transport imports in pure lower layers."""
from pathlib import Path
import tomllib
import json
import subprocess

root = Path(__file__).resolve().parents[1]
allowed = {
    "protocol": set(),
    "terminal-runtime": {"state", "node", "authority"},
    "identity": {"protocol"},
    "state": {"protocol", "identity"},
    "journal": {"protocol", "identity", "state"},
    # Durable revocation views intentionally come from journal, not a caller-created watch.
    "node": {"protocol", "identity", "journal"},
    "authority": {"protocol", "identity", "state", "journal", "node"},
    "federation": {"protocol", "identity", "state", "journal", "node", "authority", "events"},
    "events": {"state", "protocol", "node"},
    "flows": {"state", "protocol"},
    "llm-gateway": {"protocol"},
    "mcp": {"protocol", "identity", "node", "client"},
    "client": {"events", "protocol", "identity", "state", "authority", "node"},
}
for name, permitted in allowed.items():
    manifest = tomllib.loads((root / "crates" / name / "Cargo.toml").read_text())
    dependencies = manifest["dependencies"]
    local = {key for key, value in dependencies.items() if isinstance(value, dict) and "path" in value}
    if name == "mcp":
        assert local == permitted, (name, "required dependency set", local)
        required = {key for key, value in dependencies.items()
                    if not isinstance(value, dict) or not value.get("optional", False)}
        assert required == {"protocol", "identity", "serde_json", "thiserror"}, (name, "verification dependency set", required)
        assert manifest.get("features") == {
            "default": [], "forwarding": ["dep:node", "dep:client"]
        }, (name, "forwarding must be opt-in")
        assert not manifest.get("dev-dependencies") and not manifest.get("build-dependencies"), (name, "unisolated test/build dependencies")
    assert local <= permitted, (name, "forbidden dependency", local - permitted)
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        for dependency, value in manifest.get(section, {}).items():
            if isinstance(value, dict) and "path" in value:
                path = (root / "crates" / name / value["path"]).resolve()
                assert name == "federation" or path != root / "crates" / "federation", (name, "lower layer depends on federation")
                assert name == "mcp" or path != root / "crates" / "mcp", (name, "lower layer depends on mcp")
                assert path.is_relative_to(root), (name, dependency, "dependency outside platform")
    if name in {"events", "client"}:
        assert set(manifest.get("features", {})) <= ({"documents", "rooms"} if name == "client" else {"documents"}), (name, "unsupported feature")
    if name == "events":
        assert dependencies["node"].get("optional") is True, "document transport must stay optional"
    if name in {"protocol", "identity", "state"}:
        forbidden = {"tokio", "libp2p", "libp2p-stream", "reqwest", "openraft"}
        assert not forbidden.intersection(dependencies), (name, "transport in pure layer")
print("platform dependency layers verified")

metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"], cwd=root))
package_layers = {"federation" if name == "federation" else f"federation-{name}": name for name in allowed}
assert {package["name"] for package in metadata["packages"]} == set(package_layers) | {"union-tests"}, "unexpected workspace package"
for package in metadata["packages"]:
    layer = package_layers.get(package["name"])
    for dependency in package["dependencies"]:
        if dependency.get("path"):
            assert Path(dependency["path"]).resolve().is_relative_to(root), (package["name"], "dependency outside platform")
            if layer is not None and layer != "mcp":
                assert Path(dependency["path"]).resolve() != root / "crates" / "mcp", (package["name"], "lower layer depends on mcp")
            if layer is not None and layer != "federation":
                assert Path(dependency["path"]).resolve() != root / "crates" / "federation", (package["name"], "lower layer depends on federation")
    assert all("bin" not in target["kind"] for target in package["targets"]), (package["name"], "executable in library workspace")
print("library workspace has no executable targets")

# Resolve this package alone so workspace feature unification cannot hide a leak.
mcp_tree = subprocess.check_output(
    ["cargo", "tree", "--locked", "-p", "federation-mcp", "--no-default-features",
     "--edges", "normal", "--prefix", "none", "--format", "{p}"], cwd=root, text=True)
mcp_local = {line.split()[0] for line in mcp_tree.splitlines()
             if line.startswith("federation-")}
assert mcp_local == {"federation-mcp", "federation-protocol", "federation-identity"}, ("MCP verification dependency closure", mcp_local)
print("MCP verification dependency closure verified")
