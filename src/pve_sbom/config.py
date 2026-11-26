"""config.yml loading and validation.

Split of responsibilities: config.yml says *what* to scan and how; environment variables say
*where* OpenSearch is and hold every credential (see .env.example). config.yml holds no secrets.

Sections other than the core ones below belong to extensions (see pve_sbom.extensions), which
validate their own section.
"""
import os

import yaml

DEFAULT_PATH = "config.yml"
CORE_SECTIONS = ("proxmox", "nvd", "enrich")
BUILTIN_SCANNERS = ("ssh",)
BUILTIN_HOST_PACKAGE_MODES = ("scan", "off")

DEFAULT_NVD_PRODUCTS = [
    {"label": "proxmox-virtual-environment", "part": "a", "vendor": "proxmox", "product": "virtual_environment"},
]


class ConfigError(ValueError):
    pass


def read(path: str | None = None) -> dict:
    """Parses config.yml without validating it; see validate()."""
    path = path or os.environ.get("PVE_SBOM_CONFIG", DEFAULT_PATH)
    with open(path) as f:
        cfg = yaml.safe_load(f) or {}
    if not isinstance(cfg, dict):
        raise ConfigError(f"{path}: expected a mapping at the top level")
    return cfg


def section(cfg: dict, name: str) -> dict:
    return cfg.get(name) or {}


def scanner_name(cfg: dict) -> str:
    """How nodes are read: `ssh` (default) or a scanner provided by an extension."""
    return section(cfg, "proxmox").get("scanner", "ssh")


def host_package_mode(cfg: dict) -> str:
    """Where the nodes' own packages come from: `scan` (the scanner, default), `off`, or a source
    provided by an extension."""
    return section(cfg, "proxmox").get("host_packages", "scan")


def validate(cfg: dict, exts=()) -> None:
    """`exts`: the enabled extensions (pve_sbom.extensions.enabled). They validate their own
    sections and may add scanners, node sources and host package modes."""
    proxmox = section(cfg, "proxmox")
    for i, node in enumerate(proxmox.get("nodes") or []):
        if not isinstance(node, dict) or not node.get("host"):
            raise ConfigError(f"proxmox.nodes[{i}]: every entry needs a 'host'")

    for ext in exts:
        if ext.validate:
            ext.validate(cfg)

    scanners = [*BUILTIN_SCANNERS, *(s for ext in exts for s in ext.scanners)]
    scanner = scanner_name(cfg)
    if scanner not in scanners:
        raise ConfigError(f"proxmox.scanner: {scanner!r} is not available, choose from {', '.join(scanners)} "
                          "(other scanners come from extensions, enabled in their own config section)")

    modes = [*BUILTIN_HOST_PACKAGE_MODES, *(m for ext in exts for m in ext.host_package_sources)]
    mode = host_package_mode(cfg)
    if mode not in modes:
        raise ConfigError(f"proxmox.host_packages: {mode!r} is not available, choose from {', '.join(modes)} "
                          "(other modes come from extensions, enabled in their own config section)")

    if scanner == "ssh" and not proxmox.get("nodes") and not any(ext.node_sources for ext in exts):
        raise ConfigError("no nodes to scan: set proxmox.nodes, or enable an extension that discovers nodes")
