"""The extension hooks, exercised with a stand-in add-on (no real add-on involved)."""
import pytest

from conftest import FakeSSH, FakeStore
from pve_sbom import cli, extensions
from pve_sbom.config import ConfigError, validate
from pve_sbom.context import Context
from pve_sbom.extensions import Extension, HostPackageSource
from pve_sbom.ssh import Node


def _fake_run(ctx):
    pass


def _discovered(ctx):
    return [Node(host="192.0.2.50", name="found")]


def _needs_key(cfg):
    if not cfg["fake"].get("key"):
        raise ConfigError("fake.key missing")


FAKE = Extension(name="fake", validate=_needs_key, node_sources=(_discovered,),
                 host_package_sources={"fake": HostPackageSource("fake_hosts", "Node Packages (Fake)", _fake_run)})


class FakeEntryPoint:
    def __init__(self, name, obj):
        self.name, self.value, self.obj, self.loaded = name, f"{name}:extension", obj, False

    def load(self):
        self.loaded = True
        return self.obj


@pytest.fixture
def installed(monkeypatch):
    """Replaces the installed entry points with the given ones."""
    def install(*eps):
        monkeypatch.setattr(extensions, "entry_points", lambda group: list(eps) if group == extensions.GROUP else [])
        return eps
    return install


@pytest.mark.parametrize("cfg,ok", [
    ({"proxmox": {"nodes": [{"host": "a"}]}}, True),
    ({"proxmox": {}}, False),
    ({"proxmox": {"nodes": [{"name": "x"}]}}, False),
    ({"proxmox": {"nodes": [{"host": "a"}], "host_packages": "off"}}, True),
    ({"proxmox": {"nodes": [{"host": "a"}], "host_packages": "fake"}}, False),   # no extension provides it
    ({"proxmox": {"host_packages": "bogus", "nodes": [{"host": "a"}]}}, False),
])
def test_core_validation(cfg, ok):
    if ok:
        validate(cfg)
    else:
        with pytest.raises(ConfigError):
            validate(cfg)


def test_extension_adds_modes_node_sources_and_validation():
    validate({"proxmox": {"host_packages": "fake"}, "fake": {"enabled": True, "key": 1}}, [FAKE])
    with pytest.raises(ConfigError, match="fake.key"):
        validate({"proxmox": {}, "fake": {"enabled": True}}, [FAKE])


def test_only_enabled_extensions_are_loaded(installed):
    [ep] = installed(FakeEntryPoint("fake", FAKE))
    assert extensions.enabled({"fake": {"enabled": False}}) == [] and not ep.loaded
    assert extensions.enabled({"fake": {"enabled": True}}) == [FAKE] and ep.loaded


def test_enabled_but_not_installed_is_an_error(installed):
    installed()
    with pytest.raises(ConfigError, match="no installed extension"):
        extensions.enabled({"other": {"enabled": True}})
    assert extensions.enabled({"enrich": {"enabled": True}}) == []   # core sections are not extensions


def test_entry_point_must_be_an_extension(installed):
    installed(FakeEntryPoint("fake", object()))
    with pytest.raises(ConfigError, match="not a pve_sbom Extension"):
        extensions.enabled({"fake": {"enabled": True}})


def test_cli_wires_extension_into_hosts_slot_and_nodes(monkeypatch):
    cfg = {"proxmox": {"host_packages": "fake", "discover_cluster": False}, "fake": {"enabled": True, "key": 1}}
    assert cli.collectors(cfg, [FAKE])["hosts"] is _fake_run
    assert cli.collectors({"proxmox": {}}, [])["hosts"] is cli.hosts.run
    assert cli.collectors({"proxmox": {"host_packages": "off"}}, [])["hosts"] is None

    monkeypatch.setattr(cli.Store, "from_env", classmethod(lambda cls, dry_run=False: FakeStore()))
    monkeypatch.setattr(cli.SSH, "from_env", classmethod(lambda cls: FakeSSH({})))
    ctx = cli.make_context(cfg, [FAKE], dry_run=True)
    assert isinstance(ctx, Context) and ctx.nodes() == [Node(host="192.0.2.50", name="found")]
