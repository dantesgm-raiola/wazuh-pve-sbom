"""The ssh scanner end to end with fake ssh, and the inventory writer it feeds."""
import json

import pytest

from conftest import FakeSSH, FakeStore
from pve_sbom import indices, inventory
from pve_sbom.context import Context
from pve_sbom.packages import CollectError
from pve_sbom.scanners import collect
from pve_sbom.scanners import ssh as ssh_scanner
from pve_sbom.scanners.report import NodeReport
from pve_sbom.scanners.ssh.nodes import Node
from pve_sbom.scanners.ssh.transport import SSHError

QM_LIST = """      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID
       100 web01                running    4096              32.00 12345
       101 win-test             stopped    8192              64.00 0
       102 no-agent             running    2048              16.00 23456
"""
PCT_LIST = """VMID       Status     Lock         Name
200        running                 ct-dns
201        stopped    backup       ct-old
"""
STARTED = "2026-01-01T00:00:00.000+00:00"


def test_parse_lists():
    assert [(g.vmid, g.name, g.status) for g in collect.parse_qm_list(QM_LIST)] == [
        ("100", "web01", "running"), ("101", "win-test", "stopped"), ("102", "no-agent", "running")]
    assert [(g.vmid, g.name, g.status) for g in collect.parse_pct_list(PCT_LIST)] == [
        ("200", "ct-dns", "running"), ("201", "ct-old", "stopped")]


def test_qm_guest_exec_results():
    assert collect.parse_qm_guest_exec(json.dumps({"exitcode": 0, "exited": 1, "out-data": "x"})) == "x"
    for raw, msg in [("QEMU guest agent is not running", "not running"),
                     (json.dumps({"exitcode": 1, "err-data": "boom"}), "exit 1"),
                     (json.dumps({"exitcode": 0, "out-data": "x", "out-truncated": True}), "truncated")]:
        with pytest.raises(CollectError, match=msg):
            collect.parse_qm_guest_exec(raw)


def _ctx(ssh, store, nodes):
    ctx = Context(cfg={"proxmox": {"nodes": [{"host": n.host} for n in nodes]}}, store=store, ssh=ssh, started=STARTED)
    ctx._nodes = nodes
    return ctx


def _node_responses(host, deb, alpine, **extra):
    return {(host, "pveversion"): "pve-manager/9.1.9/ee7bad0a3d1546c9 (running kernel: 7.0.0-3-pve)",
            (host, "cat /etc/os-release"): deb,
            (host, "qm list"): QM_LIST, (host, "pct list"): PCT_LIST,
            (host, "qm guest exec 100 "): json.dumps({"exitcode": 0, "out-data": deb}),
            (host, "qm guest exec 102 "): "QEMU guest agent is not running",
            (host, "pct exec 200 "): alpine, **extra}


def test_inventory_over_ssh(fixture_text):
    node = Node(host="192.0.2.10", name="pve1", cluster="lab")
    deb, alpine = fixture_text("collect_debian_trixie.txt"), fixture_text("collect_alpine_3_20.txt")
    store = FakeStore()
    inventory.run(_ctx(FakeSSH(_node_responses(node.host, deb, alpine)), store, [node]), ssh_scanner.SCANNER)

    assert store.upserts[indices.INVENTORY] == [("proxmox:pve1", {
        "asset_id": "proxmox:pve1", "host": "pve1", "cluster": "lab", "product": "proxmox-virtual-environment",
        "version": "9.1.9", "asset_type": "proxmox", "last_checked": STARTED,
        "collected_at": store.upserts[indices.INVENTORY][0][1]["collected_at"]})]

    machines = dict(store.upserts[indices.MACHINES])
    assert set(machines) == {"proxmox-host:pve1"} | {f"proxmox-guest:lab:{i}" for i in ("100", "101", "102", "200", "201")}
    assert machines["proxmox-host:pve1"]["package_count"] > 10
    assert machines["proxmox-guest:lab:100"]["os_ecosystem"] == "Debian:13"
    assert machines["proxmox-guest:lab:200"]["package_manager"] == "apk"
    assert "not running" in machines["proxmox-guest:lab:102"]["collect_error"]
    assert "package_count" not in machines["proxmox-guest:lab:101"]   # stopped: last inventory kept

    pkgs = dict(store.upserts[indices.PACKAGES])
    assert pkgs["proxmox-guest:lab:100:libssl3t64"]["source_package"] == "openssl"
    assert pkgs["proxmox-host:pve1:libssl3t64"]["machine_kind"] == "proxmox_host"
    assert not any(k.startswith("proxmox-guest:lab:102:") for k in pkgs)

    # pruning: only machines read this run, only guests gone from this node
    pruned_assets = [q["bool"]["filter"][0]["terms"]["asset_id.keyword"] for i, q in store.deletes
                     if i == indices.PACKAGES and "terms" in q["bool"]["filter"][0]]
    assert pruned_assets == [["proxmox-host:pve1"], ["proxmox-guest:lab:100", "proxmox-guest:lab:200"]]
    gone = [q for i, q in store.deletes if i == indices.MACHINES]
    assert gone[0]["bool"]["must_not"][0]["terms"]["guest_id.keyword"] == ["100", "101", "102", "200", "201"]
    assert all(store.status[c]["ok"] for c in ("platform", "hosts", "guests"))


def test_unreachable_node_fails_without_pruning():
    node = Node(host="192.0.2.11", name="pve2")
    store = FakeStore()
    lost = SSHError("pve2: connection failed: Connection timed out during banner exchange", transport=True)
    ssh = FakeSSH({("192.0.2.11", ""): lost})
    with pytest.raises(RuntimeError, match="platform, hosts, guests"):
        inventory.run(_ctx(ssh, store, [node]), ssh_scanner.SCANNER)
    assert store.deletes == []
    assert [c for c in ("platform", "hosts", "guests") if store.status[c]["ok"]] == []
    assert "banner exchange" in dict(store.upserts[indices.MACHINES])["proxmox-host:pve2"]["collect_error"]
    assert len(ssh.calls) == 1   # the scan stopped at the first lost connection


def test_connection_lost_mid_scan_fails_the_node_not_one_guest(fixture_text):
    """The bug seen on a real cluster: a dropped connection while entering a container must not be
    recorded as that container's error (and the node's other guests then pruned as if fine)."""
    node = Node(host="192.0.2.10", name="pve1", cluster="lab")
    deb, alpine = fixture_text("collect_debian_trixie.txt"), fixture_text("collect_alpine_3_20.txt")
    responses = _node_responses(node.host, deb, alpine)
    responses[(node.host, "pct exec 200 ")] = SSHError("pve1: connection failed: kex_exchange_identification", transport=True)
    store = FakeStore()
    with pytest.raises(RuntimeError):
        inventory.run(_ctx(FakeSSH(responses), store, [node]), ssh_scanner.SCANNER)
    assert not any(i == indices.MACHINES for i, _ in store.deletes)        # no guest pruning
    assert not any(k.startswith("proxmox-guest:") for k, _ in store.upserts.get(indices.MACHINES, []))
    assert store.status["guests"]["ok"] is False


def test_command_failure_is_one_guest_error_only(fixture_text):
    node = Node(host="192.0.2.10", name="pve1", cluster="lab")
    deb, alpine = fixture_text("collect_debian_trixie.txt"), fixture_text("collect_alpine_3_20.txt")
    responses = _node_responses(node.host, deb, alpine)
    responses[(node.host, "pct exec 200 ")] = SSHError("pve1: 'pct exec 200' exited 255: container is locked")
    store = FakeStore()
    inventory.run(_ctx(FakeSSH(responses), store, [node]), ssh_scanner.SCANNER)
    assert "locked" in dict(store.upserts[indices.MACHINES])["proxmox-guest:lab:200"]["collect_error"]
    assert store.status["guests"]["ok"]


def test_standalone_node_asset_id_uses_node_name():
    report = NodeReport(name="pve3", cluster=None, collected_at=STARTED)
    assert inventory.guest_asset_id(report, "100") == "proxmox-guest:pve3:100"


def test_no_host_packages_when_another_source_provides_them(fixture_text):
    node = Node(host="192.0.2.10", name="pve1", cluster="lab")
    deb, alpine = fixture_text("collect_debian_trixie.txt"), fixture_text("collect_alpine_3_20.txt")
    store = FakeStore()
    inventory.run(_ctx(FakeSSH(_node_responses(node.host, deb, alpine)), store, [node]), ssh_scanner.SCANNER,
                  write_host_packages=False)
    assert "hosts" not in store.status
    assert not any(k.startswith("proxmox-host:") for k, _ in store.upserts[indices.PACKAGES])
