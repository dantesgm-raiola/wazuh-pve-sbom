"""Collector `sbom`: one row per distinct package and scope with the version spread across the
fleet - how many versions are in use, the oldest and the newest.

Scopes: "fleet" (all machines), "host" (Proxmox nodes), "guest" (VMs and containers), so each
dashboard can show its own table. dpkg versions are ordered with real dpkg semantics
(python-debian); other package managers fall back to plain string order and say so in
`version_ordering`.
"""
import logging
from collections import defaultdict

import debian.debian_support as debversion

from pve_sbom import indices

log = logging.getLogger(__name__)
NAME = "sbom"
DEB_MANAGERS = {"dpkg", "deb"}


def summarize(name: str, manager: str, scope: str, docs: list[dict], now: str) -> dict:
    versions = sorted({d["package_version"] for d in docs})
    ordering = "lexicographic"
    lo, hi = versions[0], versions[-1]
    if manager in DEB_MANAGERS:
        try:
            lo, hi = min(versions, key=debversion.Version), max(versions, key=debversion.Version)
            ordering = "debian"
        except ValueError:
            pass
    return {"package_name": name, "package_source": manager, "scope": scope,
            "versions_found": len(versions), "min_version": lo, "max_version": hi,
            "version_ordering": ordering, "machine_count": len({d["asset_id"] for d in docs}),
            "last_computed": now}


def build(package_docs, now: str) -> list[tuple[str, dict]]:
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for d in package_docs:
        groups[(d["package_name"], d.get("package_source") or "unknown")].append(d)
    rows = []
    for (name, manager), docs in groups.items():
        scoped = {"fleet": docs,
                  "host": [d for d in docs if d.get("machine_kind") == "proxmox_host"],
                  "guest": [d for d in docs if d.get("machine_kind") != "proxmox_host"]}
        for scope, subset in scoped.items():
            if subset:
                rows.append((f"{name}:{manager}:{scope}", summarize(name, manager, scope, subset, now)))
    return rows


def run(ctx) -> None:
    rows = build(ctx.store.search_all(indices.PACKAGES, {"exists": {"field": "package_name"}}), ctx.started)
    written, errors = ctx.store.bulk_upsert(indices.SBOM, rows)
    if not errors:   # packages no longer installed anywhere
        ctx.store.delete_by_query(indices.SBOM, {"range": {"last_computed": {"lt": ctx.started}}})
    log.info("sbom: %d rows written, %d errors", written, errors)
    ctx.store.report_status(NAME, ok=not errors, records=written)
    if errors:
        raise RuntimeError(f"{errors} write errors")
