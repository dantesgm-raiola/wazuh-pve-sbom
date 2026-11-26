"""Collector `wazuh_mirror` (`proxmox.host_packages: wazuh`): republishes Wazuh's own package
inventory and vulnerability findings for the Proxmox nodes into pve-sbom's indices, so node and
guest data appear together. Nothing is re-collected or re-matched: Wazuh's scanner already did
the matching for agent hosts.

Runs right after the inventory collector, instead of the nodes' packages coming from the scanner
(host_packages: scan), and writes the same asset ids (machines.host_asset_id). Host package docs get no `os_ecosystem`, so
correlate_packages skips them (no double matching).
"""
import logging

from pve_sbom import indices
from pve_sbom.config import section
from pve_sbom.machines import host_asset_id, identity, prune_assets
from pve_wazuh.discovery import agents_in_group

log = logging.getLogger(__name__)
NAME = "wazuh_mirror"
SOURCE = "wazuh-native"
PACKAGES_INDEX = "wazuh-states-inventory-packages"
VULNERABILITIES_INDEX = "wazuh-states-vulnerabilities"


def run(ctx) -> None:
    store, now = ctx.store, ctx.started
    group = section(ctx.cfg, "wazuh")["agent_group"]
    # cluster names from this run's platform docs (written by the inventory collector just before),
    # so the mirror works with any scanner, including ones that never connect to the nodes
    cluster_of = {d["host"]: d.get("cluster") for d in store.search_all(indices.INVENTORY, {"match_all": {}})}

    pkg_docs, machine_docs, match_docs, assets = [], [], [], []
    for agent in agents_in_group(store, group):
        name = agent["agent_name"]
        ident = identity(asset_id=host_asset_id(name), cluster=cluster_of.get(name), parent_host=None,
                         machine_kind="proxmox_host", guest_id=None, guest_name=name)
        count = 0
        for doc in store.search_all(PACKAGES_INDEX, {"term": {"wazuh.agent.id": agent["agent_id"]}}):
            pkg = doc["package"]
            count += 1
            pkg_docs.append((f"{ident['asset_id']}:{pkg['name']}", {
                **ident, "os_ecosystem": None, "package_name": pkg["name"], "package_version": pkg["version"],
                "source_package": None, "source_version": None,
                "package_source": pkg.get("type") or "deb", "last_checked": now}))
        machine_docs.append((ident["asset_id"], {**ident, "status": "running", "package_count": count,
                                                 "package_manager": "wazuh", "collect_error": None,
                                                 "last_checked": now}))
        assets.append(ident["asset_id"])

        for doc in store.search_all(VULNERABILITIES_INDEX, {"term": {"wazuh.agent.id": agent["agent_id"]}}):
            vuln, pkg = doc["vulnerability"], doc["package"]
            severity = vuln.get("severity")
            score = (vuln.get("score") or {}).get("base")
            match_docs.append((f"{ident['asset_id']}|{vuln['id']}|{pkg['name']}", {
                "asset_id": ident["asset_id"], "host": name, "cluster": ident["cluster"],
                "machine_kind": "proxmox_host", "product": f"pkg:deb:{pkg['name']}",
                "package_name": pkg["name"], "installed_version": pkg.get("version"),
                "cve_id": vuln["id"], "title": pkg.get("description") or vuln["id"],
                # "-" / -1.0 = not scored yet by Wazuh
                "severity": None if severity in (None, "-") else severity.lower(),
                "cvss": None if score is None or score < 0 else score,
                "confidence": "high", "source": SOURCE,
                "url": (vuln.get("scanner") or {}).get("reference"),
                "first_seen": vuln.get("detected_at") or now, "last_seen": now}))

    _, e1 = store.bulk_upsert(indices.PACKAGES, pkg_docs)
    _, e2 = store.bulk_upsert(indices.MACHINES, machine_docs)
    written, e3 = store.bulk_upsert(indices.MATCHES, match_docs, keep_first_seen=True)
    ok = not (e1 or e2 or e3)
    if ok:
        prune_assets(store, assets, now)
        store.delete_by_query(indices.MATCHES, {"bool": {"filter": [
            {"term": {"source.keyword": SOURCE}}, {"range": {"last_seen": {"lt": now}}}]}})
    log.info("wazuh_mirror: %d agents, %d host packages, %d findings", len(assets), len(pkg_docs), written)
    store.report_status(NAME, ok=ok, records=len(pkg_docs) + written)
    if not ok:
        raise RuntimeError(f"{e1 + e2 + e3} write errors")
