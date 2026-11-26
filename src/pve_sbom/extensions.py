"""Hooks for optional add-ons. pve-sbom itself only defines them; an add-on package fills them.

An add-on registers an entry point in the `pve_sbom.extensions` group. The entry point's name is
also its config.yml section, e.g. in the add-on's pyproject.toml:

    [project.entry-points."pve_sbom.extensions"]
    myaddon = "my_addon:extension"

The add-on is imported only when its section has `enabled: true`, and must resolve to an
`Extension`. An extension can:

  - validate its own config section (raise config.ConfigError),
  - provide scanners: other ways to read the nodes, selected with `proxmox.scanner: <name>`
    (see pve_sbom.scanners; a push transport's reader is the typical case),
  - add node sources for the ssh scanner: functions ctx -> [Node], merged with proxmox.nodes
    before cluster expansion (see scanners/ssh/nodes.py),
  - provide host package sources: alternatives to SSH for the nodes' own packages, selected with
    `proxmox.host_packages: <mode>` instead of `scan`. The source's collector runs right after
    the inventory, and its health tile replaces the `hosts` one in the dashboards.
"""
from dataclasses import dataclass, field
from importlib.metadata import entry_points
from typing import Callable

from pve_sbom.config import CORE_SECTIONS, ConfigError
from pve_sbom.context import NodeSource
from pve_sbom.scanners import Scanner

GROUP = "pve_sbom.extensions"
Collector = Callable[["Context"], None]


@dataclass(frozen=True)
class HostPackageSource:
    status_name: str   # collector name it reports in the status index
    title: str         # title of its dashboard health tile
    run: Collector


@dataclass(frozen=True)
class Extension:
    name: str
    validate: Callable[[dict], None] | None = None
    scanners: dict[str, Scanner] = field(default_factory=dict)
    node_sources: tuple[NodeSource, ...] = ()
    host_package_sources: dict[str, HostPackageSource] = field(default_factory=dict)


def enabled(cfg: dict) -> list[Extension]:
    """Loads the extensions whose config section has `enabled: true`. A section that asks to be
    enabled with no installed extension of that name is a config error, not silently ignored."""
    available = {ep.name: ep for ep in entry_points(group=GROUP)}
    exts = []
    for name, sec in cfg.items():
        if name in CORE_SECTIONS or not isinstance(sec, dict) or not sec.get("enabled"):
            continue
        if name not in available:
            raise ConfigError(f"{name}.enabled is true, but no installed extension is called {name!r}")
        ext = available[name].load()
        if not isinstance(ext, Extension):
            raise ConfigError(f"extension {name!r} ({available[name].value}) is not a pve_sbom Extension")
        exts.append(ext)
    return exts
