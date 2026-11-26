"""Collector `inventory`: scans the nodes with the configured scanner (proxmox.scanner), then
writes what came back. Scanners (pve_sbom.scanners) only read; everything below is the same for
all of them.

Three health records, so the dashboards can tell the parts apart:
  platform  Proxmox VE release per node                         -> pve-sbom-inventory
  hosts     the nodes' own packages (only with host_packages: scan) -> pve-sbom-packages, -machines
  guests    every VM and container                              -> pve-sbom-packages, -machines

Asset ids: nodes `proxmox-host:<node>`, guests `proxmox-guest:<cluster or node>:<vmid>` (VMIDs are
cluster-wide, so a guest keeps its id and its findings' first_seen across live migration).

Pruning only follows a clean result: packages of a machine that was read again, guests gone
from a node whose guest list was read, nodes gone from the fleet when every node answered. A
node that failed (unreachable, or its pushed run did not arrive complete) keeps its old data.
"""
import logging

from pve_sbom import indices
from pve_sbom.machines import (host_asset_id, identity, machine_doc, package_docs, prune_assets,
                               prune_missing_guests)
from pve_sbom.scanners import Scanner
from pve_sbom.scanners.report import NodeReport

log = logging.getLogger(__name__)
NAME = "inventory"
PRODUCT = "proxmox-virtual-environment"   # must equal the NVD product label in config.yml


def guest_asset_id(report: NodeReport, vmid: str) -> str:
    return f"proxmox-guest:{report.cluster or report.name}:{vmid}"


def _finish(ctx, name: str, failures: list[str], write_errors: int, records: int) -> bool:
    for f in failures:
        log.error("%s: %s", name, f)
    ok = not failures and not write_errors
    ctx.store.report_status(name, ok=ok, records=records,
                            error="; ".join(failures)[:1000] or (f"{write_errors} write errors" if write_errors else None))
    return ok


def write_platform(ctx, reports: list[NodeReport]) -> bool:
    docs, failures = [], []
    for r in reports:
        if r.failure or not r.pve_version:
            failures.append(f"{r.name}: {r.failure or r.pve_version_error or 'no Proxmox VE version'}")
            continue
        asset_id = f"proxmox:{r.name}"
        docs.append((asset_id, {"asset_id": asset_id, "host": r.name, "cluster": r.cluster, "product": PRODUCT,
                                "version": r.pve_version, "asset_type": "proxmox",
                                "last_checked": ctx.started, "collected_at": r.collected_at}))
    written, errors = ctx.store.bulk_upsert(indices.INVENTORY, docs)
    if not failures and not errors:   # every node answered: drop nodes that left the fleet
        ctx.store.delete_by_query(indices.INVENTORY, {"bool": {"filter": [
            {"term": {"asset_type.keyword": "proxmox"}}, {"range": {"last_checked": {"lt": ctx.started}}}]}})
    log.info("platform: %d nodes, %d written, %d failures", len(reports), written, len(failures))
    return _finish(ctx, "platform", failures, errors, written)


def write_hosts(ctx, reports: list[NodeReport]) -> bool:
    now = ctx.started
    pkg_docs, machine_docs, collected, failures = [], [], [], []
    for r in reports:
        ident = identity(asset_id=host_asset_id(r.name), cluster=r.cluster, parent_host=None,
                         machine_kind="proxmox_host", guest_id=None, guest_name=r.name)
        if r.failure or r.host is None:
            failures.append(f"{r.name}: {r.failure or r.host_error or 'no package inventory'}")
            machine_docs.append((ident["asset_id"], machine_doc(ident, now, error=failures[-1],
                                                                collected_at=r.collected_at)))
            continue
        pkg_docs += package_docs(ident, r.host, now)
        machine_docs.append((ident["asset_id"], machine_doc(ident, now, inv=r.host, status="running",
                                                            collected_at=r.collected_at)))
        collected.append(ident["asset_id"])
    w1, e1 = ctx.store.bulk_upsert(indices.PACKAGES, pkg_docs)
    _, e2 = ctx.store.bulk_upsert(indices.MACHINES, machine_docs)
    pruned = prune_assets(ctx.store, collected, now) if not (e1 or e2) else 0
    log.info("hosts: %d/%d nodes collected, %d package docs, %d stale docs pruned",
             len(collected), len(reports), w1, pruned)
    return _finish(ctx, "hosts", failures, e1 + e2, w1)


def write_guests(ctx, reports: list[NodeReport]) -> bool:
    now = ctx.started
    node_failures, guest_errors, written, write_errors = [], 0, 0, 0
    for r in reports:
        if r.failure or r.guests is None:
            node_failures.append(f"{r.name}: {r.failure or r.guests_error or 'guest list not read'}")
            continue
        pkg_docs, machine_docs, collected = [], [], []
        for g in r.guests:
            ident = identity(asset_id=guest_asset_id(r, g.vmid), cluster=r.cluster, parent_host=r.name,
                             machine_kind=g.kind, guest_id=g.vmid, guest_name=g.name)
            if g.status != "running":   # not entered: the last collected inventory stays
                machine_docs.append((ident["asset_id"], {**ident, "status": g.status, "last_checked": now,
                                                         "collected_at": r.collected_at}))
            elif g.inventory is None:
                guest_errors += 1
                log.warning("%s/%s (%s): %s", r.name, g.vmid, g.name, g.error)
                machine_docs.append((ident["asset_id"], machine_doc(ident, now, error=g.error, status=g.status,
                                                                    collected_at=r.collected_at)))
            else:
                pkg_docs += package_docs(ident, g.inventory, now)
                machine_docs.append((ident["asset_id"], machine_doc(ident, now, inv=g.inventory, status=g.status,
                                                                    collected_at=r.collected_at)))
                collected.append(ident["asset_id"])
        w1, e1 = ctx.store.bulk_upsert(indices.PACKAGES, pkg_docs)
        _, e2 = ctx.store.bulk_upsert(indices.MACHINES, machine_docs)
        written, write_errors = written + w1, write_errors + e1 + e2
        pruned = 0
        if not (e1 or e2):
            pruned = prune_assets(ctx.store, collected, now) + prune_missing_guests(ctx.store, r.name, [g.vmid for g in r.guests])
        log.info("%s: %d guests (%d running), %d package docs, %d stale docs pruned",
                 r.name, len(r.guests), sum(g.status == "running" for g in r.guests), len(pkg_docs), pruned)
    log.info("guests: %d package docs written, %d guest collection errors, %d node failures",
             written, guest_errors, len(node_failures))
    return _finish(ctx, "guests", node_failures, write_errors, written)


def run(ctx, scanner: Scanner, write_host_packages: bool = True) -> None:
    reports = scanner.scan(ctx)
    log.info("inventory: scanner %s returned %d node(s)", scanner.name, len(reports))
    results = {"platform": write_platform(ctx, reports)}
    if write_host_packages:
        results["hosts"] = write_hosts(ctx, reports)
    results["guests"] = write_guests(ctx, reports)
    failed = [name for name, ok in results.items() if not ok]
    if failed:
        raise RuntimeError(f"inventory incomplete: {', '.join(failed)}")
