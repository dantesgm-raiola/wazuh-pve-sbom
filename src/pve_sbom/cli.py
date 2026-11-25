"""Command line entry point.

    pve-sbom run --stage inventory              # one stage
    pve-sbom run --stage all                    # catalog, inventory, correlate, sbom in order
    pve-sbom run --stage inventory --only guests
    pve-sbom run --stage inventory --dry-run    # collect, log what would be written, write nothing
    pve-sbom nodes                              # show which nodes would be scanned
    pve-sbom dashboards --format ndjson         # saved objects for OpenSearch Dashboards

A stage runs all of its collectors even if one fails (each records its own health doc), and the
command exits non-zero if any failed, so a systemd unit shows up in `systemctl --failed`.
"""
import argparse
import logging
import sys
from typing import Callable

from pve_sbom import config as config_mod
from pve_sbom import (correlate_packages, correlate_platform, dashboards, enrich, extensions, guests, hosts,
                      nvd_catalog, platform, sbom)
from pve_sbom.context import Context
from pve_sbom.extensions import Extension, HostPackageSource
from pve_sbom.opensearch import Store
from pve_sbom.ssh import SSH

log = logging.getLogger("pve_sbom")

STAGES = {
    "catalog": ["nvd"],
    "inventory": ["platform", "hosts", "guests"],
    "correlate": ["correlate_platform", "correlate_packages", "enrich"],
    "sbom": ["sbom"],
}

SSH_HOST_PACKAGES = HostPackageSource("hosts", "Node Packages (SSH)", hosts.run)


def load(path: str | None) -> tuple[dict, list[Extension]]:
    """Reads config.yml, loads the extensions it enables, validates both."""
    cfg = config_mod.read(path)
    exts = extensions.enabled(cfg)
    config_mod.validate(cfg, exts)
    return cfg, exts


def host_package_sources(exts: list[Extension]) -> dict[str, HostPackageSource | None]:
    sources: dict[str, HostPackageSource | None] = {"ssh": SSH_HOST_PACKAGES, "off": None}
    for ext in exts:
        sources.update(ext.host_package_sources)
    return sources


def collectors(cfg: dict, exts: list[Extension]) -> dict[str, Callable | None]:
    """name -> run(ctx), or None when disabled by config."""
    host_source = host_package_sources(exts)[config_mod.host_package_mode(cfg)]
    return {
        "nvd": nvd_catalog.run, "platform": platform.run, "guests": guests.run,
        "hosts": host_source.run if host_source else None,
        "correlate_platform": correlate_platform.run, "correlate_packages": correlate_packages.run,
        "enrich": enrich.run if config_mod.section(cfg, "enrich").get("enabled", True) else None,
        "sbom": sbom.run,
    }


def make_context(cfg: dict, exts: list[Extension], dry_run: bool) -> Context:
    ctx = Context(cfg=cfg, store=Store.from_env(dry_run=dry_run), ssh=SSH.from_env())
    for ext in exts:
        ctx.node_sources.extend(ext.node_sources)
    return ctx


def cmd_run(args) -> int:
    cfg, exts = load(args.config)
    ctx = make_context(cfg, exts, args.dry_run)
    table = collectors(cfg, exts)
    names = [n for stage in (STAGES if args.stage == "all" else [args.stage]) for n in STAGES[stage]]
    if args.only:
        if args.only not in names:
            log.error("unknown collector %r for stage %s (choose from %s)", args.only, args.stage, ", ".join(names))
            return 2
        names = [args.only]

    ok = True
    for name in names:
        fn = table.get(name)
        if fn is None:
            log.info("%s: disabled by config, skipped", name)
            continue
        log.info("%s: starting", name)
        try:
            fn(ctx)
        except Exception as e:  # keep going; the failure is already in the status index
            log.error("%s failed: %s", name, e)
            ok = False
    return 0 if ok else 1


def cmd_nodes(args) -> int:
    cfg, exts = load(args.config)
    ctx = make_context(cfg, exts, dry_run=True)
    for n in ctx.nodes():
        via = f" via {n.jump}" if n.jump else ""
        print(f"{n.label}\t{n.host}{via}\tcluster={n.cluster or '-'}")
    return 0


def cmd_dashboards(args) -> int:
    """The node health tile follows proxmox.host_packages; without a config file, SSH."""
    try:
        cfg, exts = load(args.config)
        source = host_package_sources(exts)[config_mod.host_package_mode(cfg)]
    except FileNotFoundError:
        source = None
    source = source or SSH_HOST_PACKAGES
    sys.stdout.write(dashboards.render(args.format, host_tile=(source.status_name, source.title)))
    return 0


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="pve-sbom", description="Agentless SBOM and CVE correlation for Proxmox VE nodes, VMs and containers.")
    parser.add_argument("-c", "--config", help="config file (default: $PVE_SBOM_CONFIG or ./config.yml)")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="run a pipeline stage")
    p_run.add_argument("--stage", required=True, choices=[*STAGES, "all"])
    p_run.add_argument("--only", help="run a single collector of the stage")
    p_run.add_argument("--dry-run", action="store_true", help="read and collect, but write nothing to OpenSearch")
    p_run.set_defaults(func=cmd_run)

    p_nodes = sub.add_parser("nodes", help="list the nodes that would be scanned")
    p_nodes.set_defaults(func=cmd_nodes)

    p_dash = sub.add_parser("dashboards", help="print OpenSearch Dashboards saved objects")
    p_dash.add_argument("--format", choices=["ndjson", "bulk"], default="ndjson")
    p_dash.set_defaults(func=cmd_dashboards)

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        sys.exit(args.func(args))
    except (config_mod.ConfigError, OSError) as e:
        log.error("%s", e)
        sys.exit(2)
