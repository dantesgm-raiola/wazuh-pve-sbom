"""Push scanning: the line format round trip, size limits, incomplete runs, and the node runner."""
import json
import random

import pytest

from pve_sbom.packages import Inventory, Package, parse_inventory
from pve_sbom.scanners import collect
from pve_sbom.scanners.push import node as node_runner
from pve_sbom.scanners.push import records
from pve_sbom.scanners.report import GuestReport, NodeReport

STARTED = "2026-01-01T00:00:00.000+00:00"


def big_inventory(n, seed=1):
    rnd = random.Random(seed)
    pkgs = [Package(f"lib{i}-{'x' * rnd.randint(1, 40)}", f"1.{i}-{rnd.randint(1, 9)}+b1", f"src{i % 50}", f"1.{i}-1")
            for i in range(n)]
    return Inventory("debian", "13", "Debian:13", "dpkg", pkgs)


def sample_report(fixture_text):
    deb = parse_inventory(fixture_text("collect_debian_trixie.txt"))
    return NodeReport(
        name="pve1", cluster="lab", collected_at=STARTED, pve_version="9.1.9",
        host=big_inventory(3000),
        guests=[GuestReport("100", "web", "running", "qemu_vm", inventory=deb),
                GuestReport("101", "off", "stopped", "qemu_vm"),
                GuestReport("102", "noagent", "running", "qemu_vm", error="QEMU guest agent is not running"),
                GuestReport("200", "ct", "running", "lxc_ct", inventory=big_inventory(1500, seed=2))])


def test_round_trip_is_lossless(fixture_text):
    report = sample_report(fixture_text)
    lines = records.encode(report, "pve1-run1", chunk_bytes=8192)
    back = records.assemble(records.parse_line(line) for line in lines)
    assert back.extra == {"run_id": "pve1-run1"}
    back.extra = {}
    assert back == report


def test_every_line_fits_and_is_recognisable(fixture_text):
    lines = records.encode(sample_report(fixture_text), "r", chunk_bytes=4096)
    assert len(lines) > 20
    assert all(len(line.encode()) <= 4096 and line.startswith(records.PREFIX) and line.isascii() for line in lines)


def test_order_and_duplicates_do_not_matter(fixture_text):
    lines = records.encode(sample_report(fixture_text), "r", chunk_bytes=8192)
    shuffled = lines + lines[:5]
    random.Random(3).shuffle(shuffled)
    assert records.assemble(records.parse_line(x) for x in shuffled).host.packages[0].name.startswith("lib0-")


@pytest.mark.parametrize("drop,error", [
    ("run_start", "no run_start"), ("run_end", "no run_end"), ("pkgs", "lines arrived"),
])
def test_incomplete_runs_are_refused(fixture_text, drop, error):
    recs = [records.parse_line(x) for x in records.encode(sample_report(fixture_text), "r", chunk_bytes=8192)]
    victim = next(i for i, r in enumerate(recs) if r["type"] == drop)
    with pytest.raises(records.IncompleteRun, match=error):
        records.assemble(recs[:victim] + recs[victim + 1:])


def test_mixed_runs_are_refused(fixture_text):
    a = [records.parse_line(x) for x in records.encode(sample_report(fixture_text), "a", chunk_bytes=8192)]
    b = [records.parse_line(x) for x in records.encode(sample_report(fixture_text), "b", chunk_bytes=8192)]
    with pytest.raises(records.IncompleteRun):
        records.assemble(a[:-1] + b[-1:])


def test_failed_guest_listing_and_node_failure_survive():
    report = NodeReport(name="pve2", cluster="lab", collected_at=STARTED, pve_version="9.1.9",
                        host_error="dpkg returned no packages", guests_error="'qm list' exited 1: boom")
    back = records.assemble(records.parse_line(x) for x in records.encode(report, "r"))
    assert (back.guests, back.guests_error, back.host, back.host_error) == (
        None, "'qm list' exited 1: boom", None, "dpkg returned no packages")


def test_foreign_lines_are_ignored():
    assert records.parse_line('{"message":"something else"}') is None
    assert records.parse_line('{"pve_sbom":1,broken') is None


class FakeLocal:
    """Stands in for local_run on a node: answers by command prefix."""

    def __init__(self, table):
        self.table = table

    def __call__(self, command, timeout=None):
        for prefix, out in self.table.items():
            if command.startswith(prefix):
                if isinstance(out, Exception):
                    raise out
                return out
        raise collect.CommandError(f"{command[:40]!r} exited 127: not found")


def test_node_runner_end_to_end(fixture_text, tmp_path, monkeypatch, capsys):
    deb = fixture_text("collect_debian_trixie.txt")
    cluster = json.dumps([{"type": "cluster", "name": "lab"}, {"type": "node", "name": "pve1", "local": 1, "ip": "10.0.0.1"}])
    fake = FakeLocal({"pvesh get /cluster/status": cluster, "pveversion": "pve-manager/9.1.9/abc",
                      "cat /etc/os-release": deb, "qm list": "VMID NAME STATUS MEM BOOT PID\n100 web running 1 1 1\n",
                      "pct list": "VMID Status Lock Name\n", "qm guest exec 100 ": json.dumps({"exitcode": 0, "out-data": deb})})
    identify = node_runner.identify
    monkeypatch.setattr(node_runner, "local_run", fake)
    monkeypatch.setattr(node_runner, "identify", lambda: identify(fake))
    out = tmp_path / "push" / "inventory.ndjson"
    assert node_runner.main(["--output", str(out), "--chunk-bytes", "8192"]) == 0
    assert node_runner.main(["--output", str(out), "--chunk-bytes", "8192"]) == 0   # second run appended
    lines = out.read_text().splitlines()
    runs = {}
    for r in map(records.parse_line, lines):
        runs.setdefault(r["run_id"], []).append(r)
    assert len(runs) == 2
    report = records.assemble(next(iter(runs.values())))
    assert (report.name, report.cluster, report.pve_version) == ("pve1", "lab", "9.1.9")
    assert report.guests[0].inventory.ecosystem == "Debian:13"
    assert json.loads(capsys.readouterr().err.splitlines()[-1])["guests"] == 1


def test_identify_uses_pvesh_then_hostname():
    cluster = json.dumps([{"type": "cluster", "name": "lab"}, {"type": "node", "name": "pve7", "local": 1}])
    assert node_runner.identify(FakeLocal({"pvesh": cluster})) == ("pve7", "lab")
    name, cl = node_runner.identify(FakeLocal({}))
    assert name and cl is None


def test_file_is_truncated_before_it_grows_past_the_limit(tmp_path):
    path = tmp_path / "f.ndjson"
    node_runner.append_run(str(path), ["a" * 100], max_file_bytes=250)
    node_runner.append_run(str(path), ["b" * 100], max_file_bytes=250)
    node_runner.append_run(str(path), ["c" * 100], max_file_bytes=250)
    assert path.read_text() == "c" * 100 + "\n"
