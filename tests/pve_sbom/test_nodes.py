import json

from conftest import FakeSSH, FakeStore
from pve_sbom.context import Context
from pve_sbom.scanners.collect import parse_cluster_status
from pve_sbom.scanners.ssh.nodes import Node
from pve_sbom.scanners.ssh.transport import SSH, SSHError

CLUSTER = json.dumps([
    {"id": "cluster", "name": "lab", "nodes": 3, "quorate": 1, "type": "cluster", "version": 3},
    {"id": "node/pve1", "ip": "10.99.0.1", "local": 1, "name": "pve1", "nodeid": 1, "online": 1, "type": "node"},
    {"id": "node/pve2", "ip": "10.99.0.2", "local": 0, "name": "pve2", "nodeid": 2, "online": 1, "type": "node"},
    {"id": "node/pve3", "ip": "10.99.0.3", "local": 0, "name": "pve3", "nodeid": 3, "online": 0, "type": "node"},
])
PVESH = "pvesh get /cluster/status"


def ctx_for(cfg, ssh, extra=None):
    ctx = Context(cfg=cfg, store=FakeStore(), ssh=ssh)
    if extra:
        ctx.node_sources.append(lambda _ctx: extra)
    return ctx


def test_parse_cluster_status():
    cluster, members = parse_cluster_status(CLUSTER)
    assert cluster == "lab"
    assert [(m["name"], m["local"], m["online"]) for m in members] == [
        ("pve1", True, True), ("pve2", False, True), ("pve3", False, False)]


def test_one_seed_expands_to_cluster_through_jump():
    ssh = FakeSSH({("192.0.2.10", PVESH): CLUSTER})
    nodes = ctx_for({"proxmox": {"nodes": [{"host": "192.0.2.10"}]}}, ssh).nodes()
    assert nodes == [
        Node(host="192.0.2.10", name="pve1", cluster="lab"),
        Node(host="10.99.0.2", name="pve2", cluster="lab", jump="192.0.2.10"),
        Node(host="10.99.0.3", name="pve3", cluster="lab", jump="192.0.2.10"),
    ]


def test_configured_member_keeps_its_own_address():
    ssh = FakeSSH({("192.0.2.10", PVESH): CLUSTER})
    cfg = {"proxmox": {"nodes": [{"host": "192.0.2.10"}, {"host": "192.0.2.20", "name": "pve2"}]}}
    nodes = {n.name: n for n in ctx_for(cfg, ssh).nodes()}
    assert nodes["pve2"] == Node(host="192.0.2.20", name="pve2", cluster="lab")
    assert [c for c in ssh.calls if c[1].startswith(PVESH)] == [("192.0.2.10", PVESH + " --output-format json")]


def test_no_jump_when_disabled():
    ssh = FakeSSH({("192.0.2.10", PVESH): CLUSTER})
    cfg = {"proxmox": {"nodes": [{"host": "192.0.2.10"}], "jump_through_seed": False}}
    assert all(n.jump is None for n in ctx_for(cfg, ssh).nodes())


def test_discovery_failure_keeps_seed():
    ssh = FakeSSH({("192.0.2.10", PVESH): SSHError("pvesh: not found")})
    nodes = ctx_for({"proxmox": {"nodes": [{"host": "192.0.2.10"}]}}, ssh).nodes()
    assert nodes == [Node(host="192.0.2.10")]


def test_discovery_off_and_extra_sources_deduped():
    cfg = {"proxmox": {"nodes": [{"host": "192.0.2.10"}], "discover_cluster": False}}
    extra = [Node(host="192.0.2.10", name="dup"), Node(host="192.0.2.11", name="pve2")]
    nodes = ctx_for(cfg, FakeSSH({}), extra).nodes()
    assert nodes == [Node(host="192.0.2.10"), Node(host="192.0.2.11", name="pve2")]


def test_ssh_argv_key_and_proxycommand():
    argv = SSH(key="/keys/id", user="root").argv(Node(host="10.99.0.2", jump="192.0.2.10"), "pveversion")
    assert argv[-2:] == ["root@10.99.0.2", "pveversion"]
    proxy = next(a for a in argv if a.startswith("ProxyCommand="))
    assert "-i /keys/id" in proxy and "-W %h:%p root@192.0.2.10" in proxy
