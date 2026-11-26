from pve_sbom import correlate_packages as cp
from pve_sbom import dashboards, indices, sbom
from pve_sbom.correlate_platform import match_inventory
from pve_sbom.scanners.collect import parse_pveversion

import pytest

NOW = "2026-01-01T00:00:00.000+00:00"


def test_build_docs_groups_by_source_package(osv_record):
    docs = [{"asset_id": "a1", "guest_name": "web", "machine_kind": "lxc_ct", "os_ecosystem": "Debian:13",
             "package_name": b, "package_version": "3.0.3", "source_package": "apt", "source_version": "3.0.3"}
            for b in ("apt", "libapt-pkg7.0")]
    groups = cp.group_packages(docs)
    assert list(groups) == [("apt", "3.0.3", "Debian:13")]
    catalog, matches = cp.build_docs(groups, [["DSA-6607-1"]], {"DSA-6607-1": osv_record("DSA-6607-1")}, NOW)
    [(match_id, m)] = matches
    assert m["binary_packages"] == ["apt", "libapt-pkg7.0"]
    assert (m["fixed_version"], m["fix_available"], m["confidence"]) == ("3.0.4", True, "high")
    assert (m["osv_id"], m["source"], m["product"]) == ("DSA-6607-1", "osv", "pkg:Debian:13:apt")
    assert match_id == f"a1|{m['cve_id']}|apt" and len(catalog) == 1


def test_build_docs_skips_missing_records():
    groups = {("apt", "3.0.3", "Debian:13"): [{"asset_id": "a1", "package_name": "apt"}]}
    assert cp.build_docs(groups, [["GONE-1"]], {}, NOW) == ([], [])


def test_group_skips_unsupported_ecosystem():
    assert cp.group_packages([{"asset_id": "x", "os_ecosystem": None, "package_name": "p", "package_version": "1"}]) == {}


def test_platform_matching():
    assets = [{"asset_id": "proxmox:pve1", "host": "pve1", "product": "proxmox-virtual-environment", "version": "8.2.4"}]
    entry = dict(product="proxmox-virtual-environment", cve_id="CVE-X", title="t", severity="high", cvss=8.0,
                 source="nvd", url=None, affected_from=None, from_inclusive=True, affected_to="8.2.5",
                 to_inclusive=False, confidence="high", fixed_version="8.2.5")
    low = {**entry, "cve_id": "CVE-Y", "affected_to": None, "confidence": "low"}
    fixed = {**entry, "cve_id": "CVE-Z", "affected_to": "8.1.0"}
    matches = dict(match_inventory(assets, {"proxmox-virtual-environment": [entry, low, fixed]}, NOW))
    assert set(matches) == {"proxmox:pve1|CVE-X", "proxmox:pve1|CVE-Y"}


def test_pveversion():
    assert parse_pveversion("pve-manager/8.2.4/faa83925c9641325 (running kernel: 6.8.12-1-pve)\n") == "8.2.4"
    with pytest.raises(ValueError):
        parse_pveversion("command not found")


def test_sbom_scopes_and_debian_ordering():
    pkgs = [{"asset_id": "h", "machine_kind": "proxmox_host", "package_name": "bash", "package_version": "5.2.15-2+b2", "package_source": "dpkg"},
            {"asset_id": "g", "machine_kind": "lxc_ct", "package_name": "bash", "package_version": "5.2.15-2", "package_source": "dpkg"},
            {"asset_id": "g2", "machine_kind": "lxc_ct", "package_name": "bash", "package_version": "5.2.15~rc1", "package_source": "dpkg"}]
    rows = dict(sbom.build(pkgs, NOW))
    assert set(rows) == {"bash:dpkg:fleet", "bash:dpkg:host", "bash:dpkg:guest"}
    fleet = rows["bash:dpkg:fleet"]
    assert (fleet["min_version"], fleet["max_version"], fleet["machine_count"]) == ("5.2.15~rc1", "5.2.15-2+b2", 3)


def assert_dashboards_consistent(objs):
    ids = {(o["type"], o["id"]) for o in objs}
    assert len(ids) == len(objs), "duplicate saved-object ids"
    for o in objs:
        for ref in o.get("references", []):
            assert (ref["type"], ref["id"]) in ids, f"{o['id']} -> missing {ref}"
    assert all(o["id"].startswith(indices.PREFIX) for o in objs)


def test_dashboard_references_resolve():
    assert_dashboards_consistent(dashboards.build())
    custom = dashboards.build(host_tile=("other_hosts", "Node Packages (Other)"))
    assert_dashboards_consistent(custom)
    assert any(o["id"].endswith("health-other_hosts") for o in custom)
    assert not any(o["id"].endswith("health-hosts") for o in custom)
