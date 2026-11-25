"""OpenSearch Dashboards saved objects: index patterns plus four dashboards (Proxmox Nodes,
Proxmox Guests, Findings, CVE Blast Radius). Generated, not hand-edited.

    pve-sbom dashboards --format ndjson > pve-sbom-dashboards.ndjson
        -> Dashboards Management > Saved objects > Import
    pve-sbom dashboards --format bulk > objects.json
        -> POST /api/saved_objects/_bulk_create?overwrite=true  (header osd-xsrf: true)

Notes that are easy to get wrong when editing:
  - Terms aggregations use `<field>.keyword`: the indices use dynamic mapping, and aggregating
    on the `text` variant fails.
  - Every panel needs panelIndex, type and embeddableConfig besides gridData/panelRefName;
    without `type` the dashboard renders empty with no error.
  - Anything needing OR logic is a structured filter (`filter_dsl`), not query text, so it
    doesn't depend on how a query language parses boolean keywords.
"""
import json

from pve_sbom import indices

P = indices.PREFIX

INDEX_PATTERNS = {
    indices.MATCHES: "first_seen", indices.CATALOG: "published", indices.INVENTORY: "last_checked",
    indices.STATUS: "@timestamp", indices.PACKAGES: "last_checked", indices.MACHINES: "last_checked",
    indices.SBOM: None,
}

MATCH_COLUMNS = ["host", "product", "cve_id", "severity", "confidence", "kev", "epss", "installed_version",
                 "fixed_version", "source", "title"]
SBOM_COLUMNS = ["package_name", "package_source", "versions_found", "min_version", "max_version",
                "version_ordering", "machine_count"]


def _id(name: str) -> str:
    return f"{P}-{name}"


def search_source(index_id, query="", filter_dsl=None):
    filters = []
    if filter_dsl:
        filters.append({"meta": {"type": "custom", "disabled": False, "negate": False, "alias": None, "key": "query"},
                        "query": filter_dsl})
    return json.dumps({"index": index_id, "query": {"query": query, "language": "kuery"}, "filter": filters,
                       "highlightAll": True, "version": True})


def or_phrases(field, values):
    return {"bool": {"should": [{"match_phrase": {field: v}} for v in values], "minimum_should_match": 1}}


def _ref(index_id):
    return [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": index_id}]


def _vis(obj_id, title, vis_state, index_id, query="", filter_dsl=None, description=""):
    return {"type": "visualization", "id": obj_id, "attributes": {
        "title": title, "visState": json.dumps(vis_state), "uiStateJSON": "{}", "description": description,
        "kibanaSavedObjectMeta": {"searchSourceJSON": search_source(index_id, query, filter_dsl)}},
        "references": _ref(index_id)}


def pie(obj_id, title, index_id, field, query="", filter_dsl=None):
    return _vis(obj_id, title, {
        "title": title, "type": "pie",
        "params": {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True},
        "aggs": [{"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                 {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
                  "params": {"field": field, "size": 6, "order": "desc", "orderBy": "1"}}]},
        index_id, query, filter_dsl)


def table(obj_id, title, index_id, field, size=15, query="", filter_dsl=None):
    return _vis(obj_id, title, {
        "title": title, "type": "table",
        "params": {"perPage": size, "showPartialRows": False, "showMetricsAtAllLevels": False, "showTotal": False},
        "aggs": [{"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                 {"id": "2", "enabled": True, "type": "terms", "schema": "bucket",
                  "params": {"field": field, "size": size, "order": "desc", "orderBy": "1"}}]},
        index_id, query, filter_dsl)


def health_tile(obj_id, title, collector):
    return _vis(obj_id, title, {
        "title": title, "type": "metric",
        "params": {"metric": {
            "percentageMode": False, "useRanges": False, "colorSchema": "Green to Red",
            "metricColorMode": "Background", "colorsRange": [{"from": 0, "to": 1}, {"from": 1, "to": 2}],
            "labels": {"show": True}, "invertColors": True,
            "style": {"bgFill": "#000", "bgColor": True, "labelColor": True, "subText": "", "fontSize": 24}}},
        "aggs": [{"id": "1", "enabled": True, "type": "top_hits", "schema": "metric",
                  "params": {"field": "ok", "aggregate": "max", "size": 1,
                             "sortField": "@timestamp", "sortOrder": "desc"}}]},
        indices.STATUS, f'collector:"{collector}"', description="1 = last run OK, 0 = last run failed")


def saved_search(obj_id, title, index_id, columns, sort_field, query="", filter_dsl=None):
    return {"type": "search", "id": obj_id, "attributes": {
        "title": title, "description": "", "hits": 0, "columns": columns, "sort": [[sort_field, "desc"]],
        "kibanaSavedObjectMeta": {"searchSourceJSON": search_source(index_id, query, filter_dsl)}},
        "references": _ref(index_id)}


def dashboard(dashboard_id, title, description, panels):
    panel_json, refs = [], []
    for i, (ref_name, obj_type, obj_id, grid) in enumerate(panels, start=1):
        panel_json.append({"version": "2.0.0", "type": obj_type, "panelIndex": str(i), "panelRefName": ref_name,
                           "embeddableConfig": {}, "gridData": {**grid, "i": str(i)}})
        refs.append({"name": ref_name, "type": obj_type, "id": obj_id})
    return {"type": "dashboard", "id": dashboard_id, "attributes": {
        "title": title, "description": description, "panelsJSON": json.dumps(panel_json),
        "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}), "version": 1,
        # data arrives in scheduled bursts; a fixed window keeps the latest run visible
        "timeRestore": True, "timeFrom": "now-90d", "timeTo": "now",
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
        "references": refs}


SSH_HOST_TILE = ("hosts", "Node Packages (SSH)")


def build(host_tile: tuple[str, str] = SSH_HOST_TILE) -> list[dict]:
    """`host_tile`: (collector, title) of the node-packages health tile. It follows
    proxmox.host_packages, which an extension can point at its own collector."""
    objs = []
    for index_id, time_field in INDEX_PATTERNS.items():
        attrs = {"title": index_id}
        if time_field:
            attrs["timeFieldName"] = time_field
        objs.append({"type": "index-pattern", "id": index_id, "attributes": attrs})

    for name, title in [("nvd", "NVD Catalog"), ("platform", "Proxmox VE Versions"), host_tile,
                        ("guests", "Guest Packages"), ("correlate_platform", "Platform Correlation"),
                        ("correlate_packages", "Package Correlation (OSV)"), ("enrich", "KEV / EPSS"),
                        ("sbom", "SBOM Summary")]:
        objs.append(health_tile(_id(f"health-{name}"), title, name))
    tile = lambda name, x, y: ("h_" + name, "visualization", _id(f"health-{name}"), {"x": x, "y": y, "w": 12, "h": 5})

    node_q = 'machine_kind:"proxmox_host"'
    guest_f = or_phrases("machine_kind", ["qemu_vm", "lxc_ct"])

    # -- Proxmox Nodes ------------------------------------------------------------------------
    objs += [
        pie(_id("node-severity"), "Nodes: Findings by Severity", indices.MATCHES, "severity.keyword", node_q),
        pie(_id("node-confidence"), "Nodes: Findings by Confidence", indices.MATCHES, "confidence.keyword", node_q),
        table(_id("node-top-cves"), "Nodes: Top CVEs", indices.MATCHES, "cve_id.keyword", query=node_q),
        table(_id("node-findings-by-host"), "Nodes: Findings per Node", indices.MATCHES, "host.keyword", query=node_q),
        saved_search(_id("node-findings"), "Nodes: Findings", indices.MATCHES, MATCH_COLUMNS, "first_seen", node_q),
        saved_search(_id("node-platform"), "Nodes: Proxmox VE Version", indices.INVENTORY,
                     ["host", "cluster", "product", "version", "last_checked"], "last_checked"),
        saved_search(_id("node-machines"), "Nodes: Machines", indices.MACHINES,
                     ["guest_name", "cluster", "os_ecosystem", "package_count", "collect_error", "last_checked"],
                     "last_checked", node_q),
        saved_search(_id("node-sbom"), "Nodes: SBOM", indices.SBOM, SBOM_COLUMNS, "versions_found", 'scope:"host"'),
    ]
    objs.append(dashboard(_id("nodes"), "Proxmox Nodes",
        "The Proxmox VE nodes: platform version, node OS packages and their findings, node-only SBOM.", [
        ("n1", "visualization", _id("node-severity"), {"x": 0, "y": 0, "w": 16, "h": 15}),
        ("n2", "visualization", _id("node-confidence"), {"x": 16, "y": 0, "w": 16, "h": 15}),
        ("n3", "visualization", _id("node-top-cves"), {"x": 32, "y": 0, "w": 16, "h": 15}),
        ("n4", "visualization", _id("node-findings-by-host"), {"x": 0, "y": 15, "w": 24, "h": 15}),
        ("n5", "search", _id("node-machines"), {"x": 24, "y": 15, "w": 24, "h": 15}),
        ("n6", "search", _id("node-sbom"), {"x": 0, "y": 30, "w": 24, "h": 15}),
        ("n7", "search", _id("node-platform"), {"x": 24, "y": 30, "w": 24, "h": 15}),
        ("n8", "search", _id("node-findings"), {"x": 0, "y": 45, "w": 48, "h": 15}),
        tile("nvd", 0, 60), tile("platform", 12, 60), tile(host_tile[0], 24, 60), tile("correlate_platform", 36, 60),
    ]))

    # -- Proxmox Guests -----------------------------------------------------------------------
    objs += [
        pie(_id("guest-severity"), "Guests: Findings by Severity", indices.MATCHES, "severity.keyword", filter_dsl=guest_f),
        pie(_id("guest-confidence"), "Guests: Findings by Confidence", indices.MATCHES, "confidence.keyword", filter_dsl=guest_f),
        pie(_id("guest-kind"), "Guests: VM vs Container", indices.MACHINES, "machine_kind.keyword", filter_dsl=guest_f),
        pie(_id("guest-ecosystem"), "Guests: OS", indices.MACHINES, "os_ecosystem.keyword", filter_dsl=guest_f),
        table(_id("guest-top-cves"), "Guests: Top CVEs", indices.MATCHES, "cve_id.keyword", filter_dsl=guest_f),
        table(_id("guest-findings-by-guest"), "Guests: Findings per Guest", indices.MATCHES, "host.keyword", filter_dsl=guest_f),
        saved_search(_id("guest-findings"), "Guests: Findings", indices.MATCHES, MATCH_COLUMNS, "first_seen", filter_dsl=guest_f),
        saved_search(_id("guest-machines"), "Guests: Machines", indices.MACHINES,
                     ["machine_kind", "guest_name", "guest_id", "parent_host", "cluster", "status", "os_ecosystem",
                      "package_count", "collect_error", "last_checked"], "last_checked", filter_dsl=guest_f),
        saved_search(_id("guest-sbom"), "Guests: SBOM", indices.SBOM, SBOM_COLUMNS, "versions_found", 'scope:"guest"'),
        saved_search(_id("guest-errors"), "Guests: Collection Errors", indices.MACHINES,
                     ["guest_name", "guest_id", "parent_host", "machine_kind", "collect_error", "last_checked"],
                     "last_checked", "collect_error:*"),
    ]
    objs.append(dashboard(_id("guests"), "Proxmox Guests",
        "Every VM and LXC container: package SBOM collected through the node (no agent in the guests) "
        "and OSV findings. Collection errors are usually a VM without qemu-guest-agent.", [
        ("g1", "visualization", _id("guest-severity"), {"x": 0, "y": 0, "w": 12, "h": 15}),
        ("g2", "visualization", _id("guest-confidence"), {"x": 12, "y": 0, "w": 12, "h": 15}),
        ("g3", "visualization", _id("guest-kind"), {"x": 24, "y": 0, "w": 12, "h": 15}),
        ("g4", "visualization", _id("guest-ecosystem"), {"x": 36, "y": 0, "w": 12, "h": 15}),
        ("g5", "visualization", _id("guest-top-cves"), {"x": 0, "y": 15, "w": 24, "h": 15}),
        ("g6", "visualization", _id("guest-findings-by-guest"), {"x": 24, "y": 15, "w": 24, "h": 15}),
        ("g7", "search", _id("guest-machines"), {"x": 0, "y": 30, "w": 24, "h": 15}),
        ("g8", "search", _id("guest-sbom"), {"x": 24, "y": 30, "w": 24, "h": 15}),
        ("g9", "search", _id("guest-findings"), {"x": 0, "y": 45, "w": 48, "h": 15}),
        ("g10", "search", _id("guest-errors"), {"x": 0, "y": 60, "w": 48, "h": 10}),
        tile("guests", 0, 70), tile("correlate_packages", 12, 70), tile("enrich", 24, 70), tile("sbom", 36, 70),
    ]))

    # -- Findings (fleet-wide triage) ---------------------------------------------------------
    objs += [
        pie(_id("severity"), "Findings by Severity", indices.MATCHES, "severity.keyword"),
        table(_id("top-cves"), "Top CVEs by Affected Machines", indices.MATCHES, "cve_id.keyword"),
        table(_id("kev-cves"), "Known Exploited (CISA KEV)", indices.MATCHES, "cve_id.keyword", query="kev:true"),
        saved_search(_id("findings"), "Findings", indices.MATCHES, MATCH_COLUMNS, "first_seen"),
    ]
    objs.append(dashboard(_id("findings"), "Proxmox Findings",
        "All findings across nodes and guests, known-exploited CVEs first, plus every collector's last-run health.", [
        ("f1", "visualization", _id("severity"), {"x": 0, "y": 0, "w": 16, "h": 15}),
        ("f2", "visualization", _id("kev-cves"), {"x": 16, "y": 0, "w": 16, "h": 15}),
        ("f3", "visualization", _id("top-cves"), {"x": 32, "y": 0, "w": 16, "h": 15}),
        tile("nvd", 0, 15), tile("platform", 12, 15), tile(host_tile[0], 24, 15), tile("guests", 36, 15),
        tile("correlate_platform", 0, 20), tile("correlate_packages", 12, 20), tile("enrich", 24, 20), tile("sbom", 36, 20),
        ("f4", "search", _id("findings"), {"x": 0, "y": 25, "w": 48, "h": 20}),
    ]))

    # -- CVE Blast Radius ---------------------------------------------------------------------
    objs.append(dashboard(_id("blast-radius"), "CVE Blast Radius",
        'Type a CVE id in the search bar, e.g. cve_id:"CVE-2024-6387", to list every machine it affects.', [
        ("b1", "search", _id("findings"), {"x": 0, "y": 0, "w": 48, "h": 30}),
    ]))
    return objs


def render(fmt: str = "ndjson", host_tile: tuple[str, str] = SSH_HOST_TILE) -> str:
    objs = build(host_tile)
    if fmt == "bulk":
        return json.dumps(objs, indent=2)
    return "\n".join(json.dumps(o) for o in objs) + "\n"
