"""Collector `platform`: the Proxmox VE release (`pveversion`) of every node, matched later
against NVD's Proxmox VE CVEs by `correlate_platform`."""
import logging
import re

from pve_sbom import indices
from pve_sbom.ssh import SSHError

log = logging.getLogger(__name__)
NAME = "platform"
PRODUCT = "proxmox-virtual-environment"   # must equal the NVD product label in config.yml
_VERSION_RE = re.compile(r"pve-manager/(\d+(?:\.\d+)*)")


def parse_pveversion(output: str) -> str:
    m = _VERSION_RE.search(output)
    if not m:
        raise ValueError(f"no pve-manager version in output: {output.strip()[:200]!r}")
    return m.group(1)


def run(ctx) -> None:
    docs, failures = [], []
    for node in ctx.nodes():
        try:
            version = parse_pveversion(ctx.ssh.run(node, "pveversion"))
        except (SSHError, ValueError) as e:
            failures.append(str(e) if isinstance(e, SSHError) else f"{node.label}: {e}")
            continue
        asset_id = f"proxmox:{node.label}"
        docs.append((asset_id, {"asset_id": asset_id, "host": node.label, "cluster": node.cluster,
                                "product": PRODUCT, "version": version, "asset_type": "proxmox",
                                "last_checked": ctx.started}))

    written, errors = ctx.store.bulk_upsert(indices.INVENTORY, docs)
    if not failures and not errors:   # every node answered: drop nodes that left the fleet
        ctx.store.delete_by_query(indices.INVENTORY, {"bool": {"filter": [
            {"term": {"asset_type.keyword": "proxmox"}}, {"range": {"last_checked": {"lt": ctx.started}}}]}})

    for f in failures:
        log.error(f)
    log.info("platform: %d nodes, %d written, %d failures", len(docs) + len(failures), written, len(failures))
    ctx.store.report_status(NAME, ok=not failures and not errors, records=written, error="; ".join(failures) or None)
    if failures or errors:
        raise RuntimeError(f"{len(failures)} node failures, {errors} write errors")
