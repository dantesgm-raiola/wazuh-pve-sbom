import json

import pytest

from conftest import FakeSSH, FakeStore
from pve_sbom import guests, hosts, indices
from pve_sbom.context import Context
from pve_sbom.packages import CollectError
from pve_sbom.ssh import Node, SSHError

QM_LIST = """      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID
       100 web01                running    4096              32.00 12345
       101 win-test             stopped    8192              64.00 0
       102 no-agent             running    2048              16.00 23456
"""
PCT_LIST = """VMID       Status     Lock         Name
200        running                 ct-dns
201        stopped    backup       ct-old
"""


def test_parse_lists():
    assert [(g.vmid, g.name, g.status) for g in guests.parse_qm_list(QM_LIST)] == [
        ("100", "web01", "running"), ("101", "win-test", "stopped"), ("102", "no-agent", "running")]
    assert [(g.vmid, g.name, g.status) for g in guests.parse_pct_list(PCT_LIST)] == [
        ("200", "ct-dns", "running"), ("201", "ct-old", "stopped")]


def test_qm_guest_exec_results():
    assert guests.parse_qm_guest_exec(json.dumps({"exitcode": 0, "exited": 1, "out-data": "x"})) == "x"
    for raw, msg in [("QEMU guest agent is not running", "not running"),
                     (json.dumps({"exitcode": 1, "err-data": "boom"}), "exit 1"),
                     (json.dumps({"exitcode": 0, "out-data": "x", "out-truncated": True}), "truncated")]:
        with pytest.raises(CollectError, match=msg):
            guests.parse_qm_guest_exec(raw)


def _ctx(ssh, store, nodes):
    ctx = Context(cfg={"proxmox": {"nodes": [{"host": n.host} for n in nodes]}}, store=store, ssh=ssh,
                  started="2026-01-01T00:00:00.000+00:00")
    ctx._nodes = nodes
    return ctx


def test_guests_run(fixture_text):
    node = Node(host="192.0.2.10", name="pve1", cluster="lab")
    deb = fixture_text("collect_debian_trixie.txt")
    ssh = FakeSSH({
        ("192.0.2.10", "qm list"): QM_LIST,
        ("192.0.2.10", "pct list"): PCT_LIST,
        ("192.0.2.10", "qm guest exec 100 "): json.dumps({"exitcode": 0, "out-data": deb}),
        ("192.0.2.10", "qm guest exec 102 "): "QEMU guest agent is not running",
        ("192.0.2.10", "pct exec 200 "): fixture_text("collect_alpine_3_20.txt"),
    })
    store = FakeStore()
    guests.run(_ctx(ssh, store, [node]))

    machines = dict(store.upserts[indices.MACHINES])
    assert set(machines) == {f"proxmox-guest:lab:{i}" for i in ("100", "101", "102", "200", "201")}
    assert machines["proxmox-guest:lab:100"]["os_ecosystem"] == "Debian:13"
    assert machines["proxmox-guest:lab:200"]["package_manager"] == "apk"
    assert "not running" in machines["proxmox-guest:lab:102"]["collect_error"]
    assert "package_count" not in machines["proxmox-guest:lab:101"]   # stopped: last inventory kept

    pkgs = dict(store.upserts[indices.PACKAGES])
    assert pkgs["proxmox-guest:lab:100:libssl3t64"]["source_package"] == "openssl"
    assert not any(k.startswith("proxmox-guest:lab:102:") for k in pkgs)

    # pruning: only successfully collected guests, and only guests gone from this node
    prune_assets = next(q for i, q in store.deletes if i == indices.PACKAGES and "terms" in q["bool"]["filter"][0]
                        and "asset_id.keyword" in q["bool"]["filter"][0]["terms"])
    assert prune_assets["bool"]["filter"][0]["terms"]["asset_id.keyword"] == ["proxmox-guest:lab:100", "proxmox-guest:lab:200"]
    gone = [q for i, q in store.deletes if i == indices.MACHINES]
    assert gone[0]["bool"]["must_not"][0]["terms"]["guest_id.keyword"] == ["100", "101", "102", "200", "201"]
    assert store.status["guests"]["ok"]


def test_guests_node_unreachable_is_failure_without_pruning():
    node = Node(host="192.0.2.11", name="pve2")
    store = FakeStore()
    ssh = FakeSSH({("192.0.2.11", "qm list"): SSHError("pve2: connection refused")})
    with pytest.raises(RuntimeError):
        guests.run(_ctx(ssh, store, [node]))
    assert store.deletes == [] and store.status["guests"]["ok"] is False


def test_standalone_node_asset_id_uses_node_name():
    assert guests.guest_asset_id(Node(host="192.0.2.12", name="pve3"), guests.Guest("100", "x", "running", "qemu_vm")) \
        == "proxmox-guest:pve3:100"


def test_hosts_run(fixture_text):
    nodes = [Node(host="192.0.2.10", name="pve1", cluster="lab"), Node(host="192.0.2.11", name="pve2", cluster="lab")]
    ssh = FakeSSH({("192.0.2.10", "cat /etc/os-release"): fixture_text("collect_debian_trixie.txt"),
                   ("192.0.2.11", "cat /etc/os-release"): SSHError("pve2: timeout")})
    store = FakeStore()
    with pytest.raises(RuntimeError):
        hosts.run(_ctx(ssh, store, nodes))
    pkgs = dict(store.upserts[indices.PACKAGES])
    assert pkgs["proxmox-host:pve1:libssl3t64"]["machine_kind"] == "proxmox_host"
    machines = dict(store.upserts[indices.MACHINES])
    assert machines["proxmox-host:pve2"]["collect_error"]
    # only the collected node is pruned
    [(_, q)] = [d for d in store.deletes if d[0] == indices.PACKAGES]
    assert q["bool"]["filter"][0]["terms"]["asset_id.keyword"] == ["proxmox-host:pve1"]
