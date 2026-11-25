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
