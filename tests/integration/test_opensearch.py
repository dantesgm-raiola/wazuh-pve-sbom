"""End-to-end against a real OpenSearch, with SSH and OSV faked. Skipped unless
PVE_SBOM_IT_URL points at a THROWAWAY cluster - it deletes the pve-sbom-* indices.

    podman run -d -p 127.0.0.1:19200:9200 -e discovery.type=single-node \
      -e DISABLE_SECURITY_PLUGIN=true -e DISABLE_INSTALL_DEMO_CONFIG=true \
      docker.io/opensearchproject/opensearch:2.19.1
    PVE_SBOM_IT_URL=http://127.0.0.1:19200 pytest tests/integration
"""
import json
import os

import pytest
import requests

from conftest import FakeSSH
from int_sources import epss, kev, osv
from pve_sbom import correlate_packages, correlate_platform, enrich, indices, inventory, sbom
from pve_sbom.context import Context
from pve_sbom.opensearch import Store
from pve_sbom.scanners import ssh as ssh_scanner
from pve_sbom.scanners.ssh.nodes import Node

URL = os.environ.get("PVE_SBOM_IT_URL")
pytestmark = pytest.mark.skipif(not URL, reason="PVE_SBOM_IT_URL not set")

T1, T2 = "2026-01-01T00:00:00.000+00:00", "2026-01-02T00:00:00.000+00:00"
NODE = Node(host="192.0.2.10", name="pve1", cluster="lab")
PCT_RUN1 = "VMID Status Lock Name\n200 running  ct-dns\n"
QM_RUN = "VMID NAME STATUS MEM BOOT PID\n100 web01 running 1 1 1\n101 off stopped 1 1 0\n"

OSV_RECORD = {"id": "DSA-TEST-1", "upstream": ["CVE-2099-0001"], "summary": "openssl test advisory",
              "affected": [{"package": {"name": "openssl", "ecosystem": "Debian:13"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.9.9-1"}]}],
                            "ecosystem_specific": {"urgency": "high"}}]}


def get(index, doc_id):
    r = requests.get(f"{URL}/{index}/_doc/{doc_id}")
    return r.json().get("_source") if r.status_code == 200 else None


def count(index, query=None):
    requests.post(f"{URL}/{index}/_refresh")
    r = requests.post(f"{URL}/{index}/_count", json={"query": query or {"match_all": {}}})
    return r.json().get("count", 0)


@pytest.fixture(scope="module", autouse=True)
def clean():
    requests.delete(f"{URL}/{indices.PREFIX}-*", params={"expand_wildcards": "all"})
    yield


@pytest.fixture
def fake_osv(monkeypatch):
    monkeypatch.setattr(osv, "query_batch",
                        lambda s, keys: [["DSA-TEST-1"] if k[0] == "openssl" else [] for k in keys])
    monkeypatch.setattr(osv, "fetch_vulns", lambda s, ids: ({i: OSV_RECORD for i in ids}, 0))


def ctx(ssh, started):
    c = Context(cfg={"proxmox": {"nodes": [{"host": NODE.host}]}}, store=Store(URL), ssh=ssh, started=started)
    c._nodes = [NODE]
    return c


def test_two_runs_prune_and_keep_first_seen(fixture_text, fake_osv, monkeypatch):
    deb = fixture_text("collect_debian_trixie.txt")
    deb_without_openssl = "\n".join(l for l in deb.splitlines() if "\topenssl" not in l and "openssl (" not in l)

    # run 1: node + VM 100 (debian) + CT 200 (alpine) + stopped VM 101
    ssh1 = FakeSSH({(NODE.host, "qm list"): QM_RUN, (NODE.host, "pct list"): PCT_RUN1,
                    (NODE.host, "qm guest exec 100 "): json.dumps({"exitcode": 0, "out-data": deb}),
                    (NODE.host, "pct exec 200 "): fixture_text("collect_alpine_3_20.txt"),
                    (NODE.host, "cat /etc/os-release"): deb,
                    (NODE.host, "pveversion"): "pve-manager/8.2.4/abc (running kernel: 6.8.12-1-pve)"})
    c1 = ctx(ssh1, T1)
    inventory.run(c1, ssh_scanner.SCANNER)
    for mod in (correlate_packages, sbom):
        mod.run(c1)

    vm_match = "proxmox-guest:lab:100|CVE-2099-0001|openssl"
    host_match = "proxmox-host:pve1|CVE-2099-0001|openssl"
    assert get(indices.MATCHES, vm_match)["first_seen"] == T1
    assert get(indices.MATCHES, host_match)["binary_packages"]  # libssl3t64 etc. grouped under openssl
    assert get(indices.MACHINES, "proxmox-guest:lab:200")["package_manager"] == "apk"
    assert get(indices.SBOM, "musl:apk:guest")["machine_count"] == 1

    # run 2: CT 200 destroyed, VM 100 dropped openssl, node unchanged
    ssh2 = FakeSSH({(NODE.host, "qm list"): QM_RUN, (NODE.host, "pct list"): "VMID Status Lock Name\n",
                    (NODE.host, "qm guest exec 100 "): json.dumps({"exitcode": 0, "out-data": deb_without_openssl}),
                    (NODE.host, "cat /etc/os-release"): deb,
                    (NODE.host, "pveversion"): "pve-manager/8.2.4/abc"})
    c2 = ctx(ssh2, T2)
    inventory.run(c2, ssh_scanner.SCANNER)
    for mod in (correlate_packages, sbom):
        mod.run(c2)

    assert get(indices.MACHINES, "proxmox-guest:lab:200") is None                       # destroyed guest gone
    assert count(indices.PACKAGES, {"term": {"asset_id.keyword": "proxmox-guest:lab:200"}}) == 0
    assert get(indices.PACKAGES, "proxmox-guest:lab:100:libssl3t64") is None             # removed package gone
    assert get(indices.MACHINES, "proxmox-guest:lab:101")["status"] == "stopped"         # stopped guest kept
    assert get(indices.MATCHES, vm_match) is None                                        # finding resolved
    host = get(indices.MATCHES, host_match)
    assert (host["first_seen"], host["last_seen"]) == (T1, T2)                          # first_seen kept
    assert get(indices.SBOM, "musl:apk:guest") is None                                   # SBOM recomputed


def test_platform_correlation_and_enrich(monkeypatch):
    store = Store(URL)
    store.bulk_upsert(indices.CATALOG, [("c1", {
        "cve_id": "CVE-2099-0002", "product": "proxmox-virtual-environment", "title": "pve test", "severity": "high",
        "cvss": 8.1, "affected_from": None, "from_inclusive": True, "affected_to": "8.2.5", "to_inclusive": False,
        "fixed_version": "8.2.5", "published": T1, "source": "nvd", "url": None, "confidence": "high"})])
    c = ctx(FakeSSH({}), T2)
    correlate_platform.run(c)
    m = get(indices.MATCHES, "proxmox:pve1|CVE-2099-0002")
    assert m["machine_kind"] == "proxmox_host" and m["installed_version"] == "8.2.4"

    monkeypatch.setattr(kev, "fetch", lambda session=None: {"CVE-2099-0002": ["2099-01-01", "2099-02-01", "Known"]})
    monkeypatch.setattr(epss, "fetch", lambda session=None: {"CVE-2099-0001": [0.42, 0.97]})
    enrich.run(c)
    assert get(indices.MATCHES, "proxmox:pve1|CVE-2099-0002")["kev"] is True
    assert get(indices.MATCHES, "proxmox-host:pve1|CVE-2099-0001|openssl")["epss"] == 0.42
    assert get(indices.STATUS, "enrich")["ok"] == 1

    mapping = requests.get(f"{URL}/{indices.MATCHES}/_mapping").json()[indices.MATCHES]["mappings"]["properties"]
    assert mapping["first_seen"]["type"] == "date" and mapping["last_seen"]["type"] == "date"
