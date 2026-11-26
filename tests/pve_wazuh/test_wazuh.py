import pytest

from conftest import FakeSSH, FakeStore
from pve_sbom import cli, dashboards, extensions, indices, inventory
from pve_sbom.config import ConfigError
from pve_sbom.context import Context
from pve_sbom.packages import parse_inventory
from pve_sbom.scanners.push import records
from pve_sbom.scanners.report import GuestReport, NodeReport
from pve_sbom.scanners.ssh.nodes import Node
from pve_sbom.timeutil import now_iso
from pve_wazuh import agent_scanner, discovery, mirror

NOW = "2026-01-01T00:00:00.000+00:00"
ENABLED = {"proxmox": {"host_packages": "wazuh"}, "wazuh": {"enabled": True, "agent_group": "proxmox"}}


class QueryStore(FakeStore):
    """FakeStore that honours the term / bool-filter queries the Wazuh module sends."""

    def search_all(self, index, query, page_size=1000):
        yield from (d for d in self.data.get(index, []) if _matches(d, query))

    def search(self, index, body):
        docs = [d for d in self.data.get(index, []) if _matches(d, body.get("query", {"match_all": {}}))]
        for spec in body.get("sort", []):
            [(field, order)] = spec.items()
            docs.sort(key=lambda d: _field(d, field), reverse=order == "desc")
        return [{"_source": d} for d in docs[:body.get("size", 10)]]


def _field(doc, dotted):
    for part in dotted.split("."):
        doc = (doc or {}).get(part)
    return doc


def _matches(doc, query):
    if "match_all" in query:
        return True
    if "bool" in query:
        return all(_matches(doc, q) for q in query["bool"].get("filter", []))
    [(field, value)] = query["term"].items()
    got = _field(doc, field)
    return value in got if isinstance(got, list) else got == value


def agent(aid, name, groups=("proxmox",)):
    return {"wazuh": {"agent": {"id": aid, "name": name, "groups": list(groups)}}}


def network(aid, iface, *ips):
    return {"wazuh": {"agent": {"id": aid}}, "interface": {"name": iface}, "network": {"ip": list(ips)}}


WAZUH_DATA = {
    discovery.SYSTEM_INDEX: [agent("001", "pve1"), agent("002", "pve2"), agent("003", "web", groups=("linux",)),
                             agent("001", "pve1")],   # one doc per agent and something else: deduped
    discovery.NETWORKS_INDEX: [network("001", "vmbr0", "fe80::1", "192.0.2.10"), network("001", "eno1", "198.51.100.1"),
                               network("002", "eno1", "198.51.100.2")],   # pve2: nothing on vmbr0
    mirror.PACKAGES_INDEX: [{"wazuh": {"agent": {"id": "001"}}, "package": {"name": "openssl", "version": "3.5.1-1", "type": "deb"}}],
    mirror.VULNERABILITIES_INDEX: [{
        "wazuh": {"agent": {"id": "001"}}, "package": {"name": "openssl", "version": "3.5.1-1"},
        "vulnerability": {"id": "CVE-2099-0001", "severity": "High", "score": {"base": 7.5},
                          "detected_at": "2025-12-01T00:00:00.000Z", "scanner": {"reference": "https://example.org/x"}}}],
}


def test_entry_point_loads_this_extension():
    [ext] = extensions.enabled(ENABLED)
    assert ext.name == "wazuh" and ext.node_sources == (discovery.nodes,)
    assert ext.host_package_sources["wazuh"].run is mirror.run


@pytest.mark.parametrize("cfg,error", [
    (ENABLED, None),
    ({"proxmox": {"nodes": [{"host": "a"}], "host_packages": "wazuh"}}, "not available"),   # add-on not enabled
    ({"proxmox": {}, "wazuh": {"enabled": True}}, "agent_group"),
])
def test_config(tmp_path, cfg, error):
    import yaml
    path = tmp_path / "config.yml"
    path.write_text(yaml.safe_dump(cfg))
    if error is None:
        cli.load(str(path))
    else:
        with pytest.raises(ConfigError, match=error):
            cli.load(str(path))


def test_discovery_uses_ipv4_on_management_interface():
    ctx = Context(cfg=ENABLED, store=QueryStore(WAZUH_DATA), ssh=FakeSSH({}))
    assert discovery.nodes(ctx) == [Node(host="192.0.2.10", name="pve1")]


def test_mirror_writes_node_docs_under_core_asset_ids():
    store = QueryStore(WAZUH_DATA)
    store.data[indices.INVENTORY] = [{"host": "pve1", "cluster": "lab"}]   # written by the inventory collector
    ctx = Context(cfg=ENABLED, store=store, ssh=FakeSSH({}), started=NOW)
    mirror.run(ctx)

    pkgs = dict(store.upserts[indices.PACKAGES])
    assert pkgs["proxmox-host:pve1:openssl"]["os_ecosystem"] is None     # not re-matched against OSV
    assert dict(store.upserts[indices.MACHINES])["proxmox-host:pve1"]["cluster"] == "lab"
    match = dict(store.upserts[indices.MATCHES])["proxmox-host:pve1|CVE-2099-0001|openssl"]
    assert (match["severity"], match["cvss"], match["source"]) == ("high", 7.5, "wazuh-native")
    assert match["first_seen"] == "2025-12-01T00:00:00.000Z"
    assert store.status["wazuh_mirror"]["ok"]


def test_dashboards_follow_host_packages(tmp_path, capsys):
    import yaml
    path = tmp_path / "config.yml"
    path.write_text(yaml.safe_dump(ENABLED))
    with pytest.raises(SystemExit) as done:
        cli.main(["-c", str(path), "dashboards"])
    assert done.value.code == 0
    out = capsys.readouterr().out
    assert f"{indices.PREFIX}-health-wazuh_mirror" in out and f"{indices.PREFIX}-health-hosts" not in out
    assert "Node Packages (Wazuh)" in out

    source = extensions.enabled(ENABLED)[0].host_package_sources["wazuh"]
    objs = dashboards.build(host_tile=(source.status_name, source.title))
    ids = {(o["type"], o["id"]) for o in objs}
    assert all((r["type"], r["id"]) in ids for o in objs for r in o.get("references", []))


# --- the wazuh-agent scanner -----------------------------------------------------------------

AGENT_CFG = {"proxmox": {"scanner": "wazuh-agent"},
             "wazuh": {"enabled": True, "agent_group": "proxmox", "agent_scan": {"max_age_hours": 26}}}


def pushed_report(fixture_text, collected_at, cluster="lab"):
    deb = parse_inventory(fixture_text("collect_debian_trixie.txt"))
    return NodeReport(name="pve1", cluster=cluster, collected_at=collected_at, pve_version="9.1.9", host=deb,
                      guests=[GuestReport("100", "web", "running", "lxc_ct", inventory=deb),
                              GuestReport("101", "old", "stopped", "qemu_vm"),
                              GuestReport("102", "vm", "running", "qemu_vm", error="QEMU guest agent is not running")])


def as_events(agent_id, name, run_id, report, ts, drop_n=None):
    """What the manager's decoder + output make of each pushed line (deploy/wazuh/decoder.yml)."""
    out = []
    for line in records.encode(report, run_id, chunk_bytes=8192):
        r = records.parse_line(line)
        if r["n"] == drop_n:
            continue
        out.append({"@timestamp": f"{ts}.{r['n']:06d}", "wazuh": {"agent": {"id": agent_id, "name": name}},
                    "trace": {"id": run_id}, "event": {"action": r["type"], "sequence": r["n"], "original": line}})
    return out


def test_agent_scanner_uses_newest_complete_run(fixture_text):
    fresh = now_iso()
    events = (as_events("001", "pve1", "pve1-old", pushed_report(fixture_text, fresh), "2026-01-01T00:00:00")
              + as_events("001", "pve1", "pve1-new", pushed_report(fixture_text, fresh, cluster="newer"),
                          "2026-01-02T00:00:00", drop_n=3))           # newest run still missing a line
    store = QueryStore({**WAZUH_DATA, agent_scanner.DEFAULT_INDEX: events})
    [pve1, pve2] = agent_scanner.scan(Context(cfg=AGENT_CFG, store=store, ssh=FakeSSH({})))
    assert pve1.failure is None and pve1.extra["run_id"] == "pve1-old" and pve1.cluster == "lab"
    assert [g.vmid for g in pve1.guests] == ["100", "101", "102"] and pve1.guests[2].error
    assert pve2.failure and "no run" in pve2.failure                   # agent 002 never pushed


def test_agent_scanner_refuses_stale_runs(fixture_text):
    events = as_events("001", "pve1", "pve1-old", pushed_report(fixture_text, "2020-01-01T00:00:00+00:00"),
                       "2020-01-01T00:00:00")
    store = QueryStore({**WAZUH_DATA, agent_scanner.DEFAULT_INDEX: events})
    pve1 = agent_scanner.scan(Context(cfg=AGENT_CFG, store=store, ssh=FakeSSH({})))[0]
    assert "h old" in pve1.failure


def test_inventory_from_pushed_runs_matches_the_ssh_shape(fixture_text):
    events = as_events("001", "pve1", "pve1-r", pushed_report(fixture_text, now_iso()), "2026-01-01T00:00:00")
    store = QueryStore({**WAZUH_DATA, agent_scanner.DEFAULT_INDEX: events})
    ctx = Context(cfg=AGENT_CFG, store=store, ssh=FakeSSH({}), started=NOW)
    with pytest.raises(RuntimeError, match="platform, hosts, guests"):   # agent 002 has no run
        inventory.run(ctx, agent_scanner.SCANNER)
    machines = dict(store.upserts[indices.MACHINES])
    assert machines["proxmox-guest:lab:100"]["os_ecosystem"] == "Debian:13"
    assert machines["proxmox-host:pve1"]["package_count"] > 10
    assert "agent" in machines["proxmox-guest:lab:102"]["collect_error"]
    # pve1 is pruned as usual; pve2 failed, so nothing of it is touched
    assert all("pve2" not in str(q) for _, q in store.deletes)


@pytest.mark.parametrize("cfg,error", [
    (AGENT_CFG, None),
    ({"proxmox": {"scanner": "wazuh-agent", "nodes": [{"host": "a"}]}}, "not available"),   # add-on off
])
def test_agent_scanner_config(tmp_path, cfg, error):
    import yaml
    path = tmp_path / "config.yml"
    path.write_text(yaml.safe_dump(cfg))
    if error is None:
        cli.load(str(path))
    else:
        with pytest.raises(ConfigError, match=error):
            cli.load(str(path))
