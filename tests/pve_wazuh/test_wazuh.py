import pytest

from conftest import FakeSSH, FakeStore
from pve_sbom import cli, dashboards, extensions, indices
from pve_sbom.config import ConfigError
from pve_sbom.context import Context
from pve_sbom.ssh import Node
from pve_wazuh import discovery, mirror

NOW = "2026-01-01T00:00:00.000+00:00"
ENABLED = {"proxmox": {"host_packages": "wazuh"}, "wazuh": {"enabled": True, "agent_group": "proxmox"}}


class QueryStore(FakeStore):
    """FakeStore that honours the term / bool-filter queries the Wazuh module sends."""

    def search_all(self, index, query, page_size=1000):
        yield from (d for d in self.data.get(index, []) if _matches(d, query))


def _field(doc, dotted):
    for part in dotted.split("."):
        doc = (doc or {}).get(part)
    return doc


def _matches(doc, query):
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
    ctx = Context(cfg=ENABLED, store=store, ssh=FakeSSH({}), started=NOW)
    ctx._nodes = [Node(host="192.0.2.10", name="pve1", cluster="lab")]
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
