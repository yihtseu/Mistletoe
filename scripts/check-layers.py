#!/usr/bin/env python3
"""Reject platform dependency cycles and transport imports in pure lower layers."""
from pathlib import Path
import tomllib
import json
import subprocess

root = Path(__file__).resolve().parents[1]
allowed = {
    "protocol": set(),
    "terminal": {"state", "node", "authority"},
    "identity": {"protocol"},
    "state": {"protocol", "identity"},
    "journal": {"protocol", "identity", "state"},
    # Durable revocation views intentionally come from journal, not a caller-created watch.
    "node": {"protocol", "identity", "journal"},
    "authority": {"protocol", "identity", "state", "journal", "node"},
    "federation": {"protocol", "identity", "state", "journal", "node", "authority", "events"},
    "events": {"state", "protocol", "node"},
    "flows": {"state", "protocol"},
    "gateway": {"protocol"},
    "verifier": {"protocol"},
    "sandbox": {"protocol"},
    "crosscheck": {"protocol", "flows", "gateway"},
    "indexer": {"protocol", "state"},
    "mcp": {"protocol", "identity", "node", "client"},
    "client": {"events", "protocol", "identity", "state", "authority", "node"},
}
metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"], cwd=root))
package_layers = {name: name for name in allowed}
assert {package["name"] for package in metadata["packages"]} == set(package_layers) | {"federation", "gateway", "terminal", "tests", "agentic"}, "unexpected workspace package"
for package in metadata["packages"]:
    name = package["name"]
    layer = package_layers.get(name)
    manifest = tomllib.loads(Path(package["manifest_path"]).read_text())
    declarations = [manifest, *manifest.get("target", {}).values()]
    for table in declarations:
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            assert all(isinstance(value, dict) and value.get("workspace") is True
                       for value in table.get(section, {}).values()), (name, "dependencies must use the shared workspace declarations")
    local = set()
    for dependency in package["dependencies"]:
        if dependency.get("path"):
            assert Path(dependency["path"]).resolve().is_relative_to(root), (name, "dependency outside project")
            dependency_layer = package_layers.get(dependency["name"])
            if layer is not None:
                assert dependency["name"] != "agentic", (name, "library depends on executable")
                assert layer == "mcp" or dependency_layer != "mcp", (name, "lower layer depends on mcp")
                assert layer == "federation" or dependency_layer != "federation", (name, "lower layer depends on federation")
                if dependency["kind"] is None:
                    local.add(dependency_layer)
    if layer is not None:
        assert local <= allowed[layer], (name, "forbidden dependency", local - allowed[layer])
    normal = {dependency.get("rename") or dependency["name"]
              for dependency in package["dependencies"] if dependency["kind"] is None}
    if layer == "mcp":
        assert local == allowed[layer], (name, "required dependency set", local)
        required = {dependency.get("rename") or dependency["name"]
                    for dependency in package["dependencies"]
                    if dependency["kind"] is None and not dependency["optional"]}
        assert required == {"protocol", "identity", "serde_json", "thiserror"}, (name, "verification dependency set", required)
        assert manifest.get("features") == {
            "default": [], "forwarding": ["dep:node", "dep:client"]
        }, (name, "forwarding must be opt-in")
        assert not manifest.get("dev-dependencies") and not manifest.get("build-dependencies"), (name, "unisolated test/build dependencies")
    if layer in {"events", "client"}:
        assert set(manifest.get("features", {})) <= ({"documents", "rooms"} if layer == "client" else {"documents"}), (name, "unsupported feature")
    if layer == "events":
        assert next(dependency for dependency in package["dependencies"] if (dependency.get("rename") or dependency["name"]) == "node")["optional"], "document transport must stay optional"
    if layer in {"protocol", "identity", "state"}:
        forbidden = {"tokio", "libp2p", "libp2p-stream", "reqwest", "openraft"}
        assert not forbidden.intersection(normal), (name, "transport in pure layer")
    binaries = [target["name"] for target in package["targets"] if "bin" in target["kind"]]
    assert binaries == (["agentic"] if name == "agentic" else []), (name, "unexpected executable target")
print("shared workspace dependencies and library layers verified")
print("agentic executable and library targets verified")

# Resolve this package alone so workspace feature unification cannot hide a leak.
mcp_tree = subprocess.check_output(
    ["cargo", "tree", "--locked", "-p", "mcp", "--no-default-features",
     "--edges", "normal", "--prefix", "none", "--format", "{p}"], cwd=root, text=True)
mcp_local = {line.split()[0] for line in mcp_tree.splitlines()
             if line.split()[0] in package_layers}
assert mcp_local == {"mcp", "protocol", "identity"}, ("MCP verification dependency closure", mcp_local)
print("MCP verification dependency closure verified")
