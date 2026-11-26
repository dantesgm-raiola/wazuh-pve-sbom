"""Document shapes for the packages/machines indices, shared by node and guest collection, plus
the pruning that keeps them current.

Without pruning, an upsert-only index keeps every package ever seen: an upgraded-away or removed
package, or a destroyed guest, would keep producing findings forever.
"""
from pve_sbom import indices
from pve_sbom.packages import Inventory

GUEST_KINDS = ["qemu_vm", "lxc_ct"]


def host_asset_id(node_name: str) -> str:
    """Asset id of a Proxmox node. Every source of node packages must use it, so a node's
    findings keep their identity whichever source collected them."""
    return f"proxmox-host:{node_name}"


def identity(*, asset_id: str, cluster: str | None, parent_host: str | None, machine_kind: str,
             guest_id: str | None, guest_name: str | None) -> dict:
    return {"asset_id": asset_id, "cluster": cluster, "parent_host": parent_host,
            "machine_kind": machine_kind, "guest_id": guest_id, "guest_name": guest_name}


def package_docs(ident: dict, inv: Inventory, now: str) -> list[tuple[str, dict]]:
    return [
        (f"{ident['asset_id']}:{p.name}", {
            **ident, "os_ecosystem": inv.ecosystem, "package_name": p.name, "package_version": p.version,
            "source_package": p.source_name, "source_version": p.source_version,
            "package_source": inv.manager, "last_checked": now,
        })
        for p in inv.packages
    ]


def machine_doc(ident: dict, now: str, inv: Inventory | None = None, error: str | None = None,
                status: str | None = None, collected_at: str | None = None) -> dict:
    """Partial doc on failure (no inventory): package_count etc. from the last good run stay.
    `collected_at` is when the machine was read; it differs from `now` (the run) for pushed scans."""
    doc = {**ident, "status": status, "collect_error": error, "last_checked": now, "collected_at": collected_at or now}
    if inv is not None:
        doc.update({"os_id": inv.os_id, "os_version": inv.os_version, "os_ecosystem": inv.ecosystem,
                    "package_manager": inv.manager, "package_count": len(inv.packages)})
    return doc


def prune_assets(store, asset_ids: list[str], started: str) -> int:
    """Removes package docs of successfully re-collected machines that this run didn't rewrite."""
    if not asset_ids:
        return 0
    return store.delete_by_query(indices.PACKAGES, {"bool": {"filter": [
        {"terms": {"asset_id.keyword": asset_ids}},
        {"range": {"last_checked": {"lt": started}}},
    ]}})


def prune_missing_guests(store, parent_host: str, present_guest_ids: list[str]) -> int:
    """Removes packages + machine docs for guests that no longer exist on `parent_host`.
    A guest that migrated is rewritten under its new node in the same run (asset ids are
    cluster-scoped), so only truly gone guests disappear."""
    query = {"bool": {
        "filter": [{"term": {"parent_host.keyword": parent_host}},
                   {"terms": {"machine_kind.keyword": GUEST_KINDS}}],
        "must_not": [{"terms": {"guest_id.keyword": present_guest_ids}}] if present_guest_ids else [],
    }}
    return store.delete_by_query(indices.PACKAGES, query) + store.delete_by_query(indices.MACHINES, query)
