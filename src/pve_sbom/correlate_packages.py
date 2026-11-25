"""Collector `correlate_packages`: every package doc with a known OSV ecosystem (nodes collected
over SSH and all guests) x OSV -> catalog + matches.

The OSV lookups and the reading of each advisory are int_sources.osv. This module groups the
inventory into queries, turns the answers into catalog and match documents, and prunes:

  - One query per distinct (source package, source version, ecosystem), fanned out to every
    machine and binary package that shares it. Source names matter: see int_sources.osv.
  - Findings that this run no longer produces (package upgraded, guest destroyed) are deleted,
    but only after a run in which every OSV lookup succeeded.
"""
import logging

from int_sources import osv
from int_sources.http import session
from int_sources.records import catalog_doc, catalog_id
from pve_sbom import USER_AGENT, indices

log = logging.getLogger(__name__)
NAME = "correlate_packages"


def group_packages(docs) -> dict[osv.Key, list[dict]]:
    """One OSV query per distinct (source package, version, ecosystem); fans out to every
    machine and binary package that shares it."""
    groups: dict[osv.Key, list[dict]] = {}
    for d in docs:
        if not d.get("os_ecosystem") or not d.get("package_name"):
            continue
        key = (d.get("source_package") or d["package_name"],
               d.get("source_version") or d["package_version"], d["os_ecosystem"])
        groups.setdefault(key, []).append(d)
    return groups


def build_docs(groups: dict[osv.Key, list[dict]], ids_per_key: list[list[str]], records: dict[str, dict],
               now: str) -> tuple[list, list]:
    catalog, matches = {}, {}
    for (name, version, eco), vuln_ids in zip(groups.keys(), ids_per_key):
        for vid in vuln_ids:
            vuln = records.get(vid)
            a = osv.assess(vuln, name, version, eco) if vuln is not None else None
            if a is None:
                continue
            product = f"pkg:{eco}:{name}"
            catalog[catalog_id(osv.SOURCE, product, a.cve_id, eco)] = catalog_doc(
                source=osv.SOURCE, product=product, cve_id=a.cve_id, title=a.title, severity=a.severity, cvss=None,
                affected_from=None, affected_to=a.fixed_version, from_inclusive=True, to_inclusive=False,
                fixed_version=a.fixed_version, published=a.published, url=a.url, confidence=a.confidence)

            by_asset: dict[str, list[dict]] = {}
            for d in groups[(name, version, eco)]:
                by_asset.setdefault(d["asset_id"], []).append(d)
            for asset_id, docs in by_asset.items():
                d = docs[0]
                matches[f"{asset_id}|{a.cve_id}|{name}"] = {
                    "asset_id": asset_id, "host": d.get("guest_name") or asset_id, "cluster": d.get("cluster"),
                    "parent_host": d.get("parent_host"), "machine_kind": d.get("machine_kind"),
                    "product": product, "package_name": name, "installed_version": version,
                    "binary_packages": sorted({x["package_name"] for x in docs}),
                    "cve_id": a.cve_id, "osv_id": a.osv_id, "title": a.title, "severity": a.severity, "cvss": None,
                    "confidence": a.confidence, "fixed_version": a.fixed_version,
                    "fix_available": a.fixed_version is not None, "source": osv.SOURCE, "url": a.url,
                    "first_seen": now, "last_seen": now,
                }
    return list(catalog.items()), list(matches.items())


def run(ctx) -> None:
    store = ctx.store
    groups = group_packages(store.search_all(indices.PACKAGES, {"exists": {"field": "os_ecosystem"}}))
    log.info("correlate_packages: %d distinct (source package, version, ecosystem) keys", len(groups))

    http = session(USER_AGENT)
    ids_per_key = osv.query_batch(http, list(groups.keys())) if groups else []
    records, fetch_failures = osv.fetch_vulns(http, {v for ids in ids_per_key for v in ids})
    catalog, matches = build_docs(groups, ids_per_key, records, ctx.started)

    _, cat_errors = store.bulk_upsert(indices.CATALOG, catalog)
    written, match_errors = store.bulk_upsert(indices.MATCHES, matches, keep_first_seen=True)
    ok = not (cat_errors or match_errors or fetch_failures)
    resolved = 0
    if ok:
        resolved = store.delete_by_query(indices.MATCHES, {"bool": {"filter": [
            {"term": {"source.keyword": osv.SOURCE}}, {"range": {"last_seen": {"lt": ctx.started}}}]}})
    log.info("correlate_packages: %d advisories, %d findings written, %d resolved, %d fetch failures",
             len(records), written, resolved, fetch_failures)
    store.report_status(NAME, ok=ok, records=written,
                        error=None if ok else f"{fetch_failures} OSV fetch failures, {cat_errors + match_errors} write errors")
    if not ok:
        raise RuntimeError("correlate_packages incomplete; stale findings were not pruned")
