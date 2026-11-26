"""Keeps the three packages apart:

    int_sources  feed fetching and interpretation; imports neither of the others
    pve_sbom     Proxmox tools; imports int_sources, knows nothing about Wazuh
    pve_wazuh    everything Wazuh; plugs into pve_sbom through pve_sbom.extensions
"""
import ast
import pathlib

import pytest

SRC = pathlib.Path(__file__).parents[1] / "src"
PACKAGES = ("int_sources", "pve_sbom", "pve_wazuh")


def top_level_imports(package: str) -> dict[str, set[str]]:
    """file name -> top-level names of the modules it imports."""
    out = {}
    for path in sorted((SRC / package).rglob("*.py")):
        names = set()
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                names |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                names.add(node.module.split(".")[0])
        out[path.name] = names
    return out


@pytest.mark.parametrize("package,forbidden", [
    ("int_sources", {"pve_sbom", "pve_wazuh"}),
    ("pve_sbom", {"pve_wazuh"}),
])
def test_import_direction(package, forbidden):
    for name, imported in top_level_imports(package).items():
        assert not imported & forbidden, f"{package}/{name} imports {imported & forbidden}"


def test_core_has_no_wazuh_knowledge():
    for path in (SRC / "pve_sbom").rglob("*.py"):
        assert "wazuh" not in path.read_text().lower(), f"pve_sbom/{path.name} mentions Wazuh"


def test_only_int_sources_fetches_feeds():
    """pve_sbom speaks HTTP only to OpenSearch; every feed goes through int_sources."""
    users = {name for name, imported in top_level_imports("pve_sbom").items() if "requests" in imported}
    assert users == {"opensearch.py"}


def _node_runner_modules():
    import importlib.util
    spec = importlib.util.spec_from_file_location("build_node_runner", SRC.parent / "tools" / "build_node_runner.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_node_runner_is_standard_library_only():
    """The push node runner runs on the hypervisor's own python3 with nothing installed: everything
    it imports must be the standard library or one of the modules shipped in the .pyz."""
    import sys
    build = _node_runner_modules()
    shipped = {m[:-3].replace("/", ".").removesuffix(".__init__") for m in build.NODE_RUNNER_MODULES}
    for rel in build.NODE_RUNNER_MODULES:
        for node in ast.walk(ast.parse((SRC / rel).read_text())):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                [node.module] if isinstance(node, ast.ImportFrom) and node.module and not node.level else []
            for name in names:
                ok = name.split(".")[0] in sys.stdlib_module_names or name in shipped
                assert ok, f"{rel} imports {name}, which is not shipped to the nodes"


def test_node_runner_builds_and_runs(tmp_path):
    import subprocess
    import sys
    out = _node_runner_modules().build(tmp_path / "pve-sbom-node.pyz")
    # -I: isolated, so nothing from this checkout or the venv can leak in
    r = subprocess.run([sys.executable, "-I", str(out), "--help"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and "pve-sbom-node" in r.stdout, r.stderr
