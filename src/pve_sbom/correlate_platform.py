"""Collector `correlate_platform`: node Proxmox VE versions (inventory index) x NVD catalog ->
matches. Index-to-index only, no external calls.

Low-confidence catalog entries (no usable version bound) still produce a match, flagged
confidence=low, rather than being dropped: for Proxmox VE that is sometimes the only signal.
"""
import logging
from collections import defaultdict

from int_sources import nvd
from int_sources.versions import version_in_range
from pve_sbom import indices

log = logging.getLogger(__name__)
NAME = "correlate_platform"
SOURCES = [nvd.SOURCE]


def match_inventory(assets: list[dict], catalog: dict[str, list[dict]], now: str) -> list[tuple[str, dict]]:
    matches = []
    for asset in assets:
        for entry in catalog.get(asset["product"], []):
            if entry["confidence"] != "low" and not version_in_range(
                    asset["version"], entry["affected_from"], entry["from_inclusive"],
                    entry["affected_to"], entry["to_inclusive"]):
                continue
            key = entry["cve_id"] or entry["title"][:40]
            matches.append((f"{asset['asset_id']}|{key}", {
                "asset_id": asset["asset_id"], "host": asset["host"], "cluster": asset.get("cluster"),
                "machine_kind": "proxmox_host", "product": asset["product"],
                "installed_version": asset["version"], "cve_id": entry["cve_id"], "title": entry["title"],
                "severity": entry["severity"], "cvss": entry["cvss"], "confidence": entry["confidence"],
                "fixed_version": entry.get("fixed_version"), "source": entry["source"], "url": entry["url"],
                "first_seen": now, "last_seen": now,
            }))
    return matches


def run(ctx) -> None:
    catalog: dict[str, list[dict]] = defaultdict(list)
    for doc in ctx.store.search_all(indices.CATALOG, {"terms": {"source.keyword": SOURCES}}):
        catalog[doc["product"]].append(doc)
    assets = list(ctx.store.search_all(indices.INVENTORY, {"match_all": {}}))

    matches = match_inventory(assets, catalog, ctx.started)
    written, errors = ctx.store.bulk_upsert(indices.MATCHES, matches, keep_first_seen=True)
    pruned = 0
    if not errors:  # findings no longer produced (upgraded node, removed node) are resolved
        pruned = ctx.store.delete_by_query(indices.MATCHES, {"bool": {"filter": [
            {"terms": {"source.keyword": SOURCES}}, {"range": {"last_seen": {"lt": ctx.started}}}]}})
    log.info("correlate_platform: %d nodes, %d matches written, %d resolved", len(assets), written, pruned)
    ctx.store.report_status(NAME, ok=not errors, records=written)
    if errors:
        raise RuntimeError(f"{errors} write errors")
