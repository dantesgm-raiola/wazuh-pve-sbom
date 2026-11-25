"""Collector `hosts`: installed packages of each Proxmox node itself, over SSH.

Enabled with `proxmox.host_packages: ssh` (the default). An extension can provide another
source for the same slot (see pve_sbom.extensions); only one runs, so node findings are never
doubled.
"""
import logging

from pve_sbom import indices
from pve_sbom.machines import host_asset_id, identity, machine_doc, package_docs, prune_assets
from pve_sbom.packages import COLLECT_SCRIPT, CollectError, parse_inventory
from pve_sbom.ssh import SSHError

log = logging.getLogger(__name__)
NAME = "hosts"


def run(ctx) -> None:
    now, store = ctx.started, ctx.store
    pkg_docs, machine_docs, collected, failures = [], [], [], []

    for node in ctx.nodes():
        ident = identity(asset_id=host_asset_id(node.label), cluster=node.cluster, parent_host=None,
                         machine_kind="proxmox_host", guest_id=None, guest_name=node.label)
        try:
            inv = parse_inventory(ctx.ssh.run(node, COLLECT_SCRIPT))
        except (SSHError, CollectError) as e:
            failures.append(str(e) if isinstance(e, SSHError) else f"{node.label}: {e}")
            machine_docs.append((ident["asset_id"], machine_doc(ident, now, error=failures[-1])))
            continue
        pkg_docs += package_docs(ident, inv, now)
        machine_docs.append((ident["asset_id"], machine_doc(ident, now, inv=inv, status="running")))
        collected.append(ident["asset_id"])

    w1, e1 = store.bulk_upsert(indices.PACKAGES, pkg_docs)
    w2, e2 = store.bulk_upsert(indices.MACHINES, machine_docs)
    pruned = prune_assets(store, collected, now) if not (e1 or e2) else 0

    for f in failures:
        log.error(f)
    log.info("hosts: %d/%d nodes collected, %d package docs, %d stale docs pruned",
             len(collected), len(collected) + len(failures), w1, pruned)
    store.report_status(NAME, ok=not failures and not (e1 or e2), records=w1, error="; ".join(failures) or None)
    if failures or e1 or e2:
        raise RuntimeError(f"{len(failures)} node failures, {e1 + e2} write errors")
