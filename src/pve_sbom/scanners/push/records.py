"""Line format of a pushed run: one node's NodeReport as NDJSON, and back.

Every line is a JSON object that starts with `{"pve_sbom":1,` (so a pipeline can pick the lines
out by prefix), is ASCII-only, and is at most `chunk_bytes` bytes long, because line shippers cap
the size of one event (agents' log collectors typically at 64 KB). Package lists are split across
lines to fit.

  run_start  node, cluster, collected_at, pve_version, pve_version_error, guests_error, failure,
             guests: [{vmid, name, status, kind}]
  inventory  target ("host" or a vmid), then either error, or os_id, os_version, ecosystem,
             manager, packages (count) and chunks (number of pkgs lines)
  pkgs       target, seq, of, rows: one "name\\tversion\\tsource\\tsource_version\\n" per package
  run_end    records: number of lines in the run, this one included

Every line also has run_id and n, its 1-based position in the run. Shippers may deliver lines
late, twice or out of order; assemble() sorts that out and accepts a run only when it holds
run_start, run_end, all `records` positions and every chunk of every inventory.
"""
import json
from typing import Iterable

from pve_sbom.packages import Inventory, Package
from pve_sbom.scanners.report import GuestReport, NodeReport

VERSION = 1
PREFIX = '{"pve_sbom":1,'
DEFAULT_CHUNK_BYTES = 32 * 1024
MAX_ERROR = 300


class IncompleteRun(ValueError):
    pass


def _dumps(record: dict) -> str:
    return json.dumps({"pve_sbom": VERSION, **record}, separators=(",", ":"), ensure_ascii=True)


def _err(text: str | None) -> str | None:
    return text[:MAX_ERROR] if text else text


def _chunks(rows: list[str], budget: int) -> list[list[str]]:
    out, cur, size = [], [], 0
    for row in rows:
        cost = len(json.dumps(row + "\n", ensure_ascii=True)) - 2
        if cost > budget:
            raise ValueError(f"package row longer than one line allows: {row[:80]!r}")
        if cur and size + cost > budget:
            out.append(cur)
            cur, size = [], 0
        cur.append(row)
        size += cost
    if cur:
        out.append(cur)
    return out


def encode(report: NodeReport, run_id: str, chunk_bytes: int = DEFAULT_CHUNK_BYTES) -> list[str]:
    """NodeReport -> the lines of one run, in order."""
    guests = report.guests or []
    records = [{"type": "run_start", "run_id": run_id, "node": report.name, "cluster": report.cluster,
                "collected_at": report.collected_at, "pve_version": report.pve_version,
                "pve_version_error": _err(report.pve_version_error), "guests_error": _err(report.guests_error),
                "failure": _err(report.failure), "guests_listed": report.guests is not None,
                "guests": [{"vmid": g.vmid, "name": g.name, "status": g.status, "kind": g.kind} for g in guests]}]

    # size of a pkgs line without its rows, with generous numbers, so every line stays <= chunk_bytes
    overhead = len(_dumps({"type": "pkgs", "run_id": run_id, "target": "9" * 12, "seq": 99999,
                           "of": 99999, "rows": "", "n": 9999999}))
    targets = [("host", report.host, report.host_error)] if (report.host or report.host_error) else []
    targets += [(g.vmid, g.inventory, g.error) for g in guests if g.inventory or g.error]
    for target, inv, error in targets:
        if inv is None:
            records.append({"type": "inventory", "run_id": run_id, "target": target, "error": _err(error)})
            continue
        rows = [f"{p.name}\t{p.version}\t{p.source_name}\t{p.source_version}" for p in inv.packages]
        chunks = _chunks(rows, chunk_bytes - overhead)
        records.append({"type": "inventory", "run_id": run_id, "target": target, "error": None,
                        "os_id": inv.os_id, "os_version": inv.os_version, "ecosystem": inv.ecosystem,
                        "manager": inv.manager, "packages": len(rows), "chunks": len(chunks)})
        records += [{"type": "pkgs", "run_id": run_id, "target": target, "seq": i, "of": len(chunks),
                     "rows": "".join(r + "\n" for r in c)} for i, c in enumerate(chunks, 1)]
    records.append({"type": "run_end", "run_id": run_id, "records": len(records) + 1})
    for n, r in enumerate(records, 1):
        r["n"] = n

    lines = [_dumps(r) for r in records]
    too_long = [i for i, line in enumerate(lines, 1) if len(line) > chunk_bytes]
    if too_long:   # only run_start can get here: hundreds of guests on one node
        raise ValueError(f"line(s) {too_long[:5]} exceed {chunk_bytes} bytes; raise chunk_bytes")
    return lines


def parse_line(line: str) -> dict | None:
    """The record in `line`, or None when the line is not one of ours."""
    line = line.strip()
    if not line.startswith(PREFIX):
        return None
    try:
        return json.loads(line)
    except json.JSONDecodeError:
        return None


def assemble(records: Iterable[dict]) -> NodeReport:
    """Records of one run (any order, duplicates allowed) -> NodeReport. Raises IncompleteRun."""
    by_n: dict[int, dict] = {}
    for r in records:
        by_n.setdefault(r["n"], r)
    start = next((r for r in by_n.values() if r["type"] == "run_start"), None)
    end = next((r for r in by_n.values() if r["type"] == "run_end"), None)
    if start is None or end is None:
        raise IncompleteRun("no run_start" if start is None else "no run_end yet")
    run_id = start["run_id"]
    if any(r["run_id"] != run_id for r in by_n.values()):
        raise IncompleteRun("records of more than one run")
    if len(by_n) != end["records"] or set(by_n) != set(range(1, end["records"] + 1)):
        missing = sorted(set(range(1, end["records"] + 1)) - set(by_n))
        raise IncompleteRun(f"{len(by_n)}/{end['records']} lines arrived; missing n={missing[:10]}")

    inventories: dict[str, Inventory | str] = {}
    pkgs: dict[str, dict[int, str]] = {}
    for r in by_n.values():
        if r["type"] == "pkgs":
            pkgs.setdefault(r["target"], {})[r["seq"]] = r["rows"]
    for r in by_n.values():
        if r["type"] != "inventory":
            continue
        if r.get("error") is not None:
            inventories[r["target"]] = r["error"]
            continue
        got = pkgs.get(r["target"], {})
        if sorted(got) != list(range(1, r["chunks"] + 1)):
            raise IncompleteRun(f"{r['target']}: package chunks {sorted(got)} of {r['chunks']}")
        packages = [Package(*row.split("\t")) for seq in sorted(got) for row in got[seq].splitlines() if row]
        if len(packages) != r["packages"]:
            raise IncompleteRun(f"{r['target']}: {len(packages)} of {r['packages']} packages")
        inventories[r["target"]] = Inventory(r["os_id"], r["os_version"], r["ecosystem"], r["manager"], packages)

    def split(target):
        value = inventories.get(target)
        return (value, None) if isinstance(value, Inventory) else (None, value)

    host, host_error = split("host")
    guests = None
    if start.get("guests_listed", True) and start.get("guests_error") is None and not start.get("failure"):
        guests = []
        for g in start["guests"]:
            inv, error = split(g["vmid"])
            guests.append(GuestReport(g["vmid"], g["name"], g["status"], g["kind"], inv, error))
    return NodeReport(
        name=start["node"], cluster=start["cluster"], collected_at=start["collected_at"],
        pve_version=start["pve_version"], pve_version_error=start["pve_version_error"],
        host=host, host_error=host_error, guests=guests, guests_error=start["guests_error"],
        failure=start["failure"], extra={"run_id": run_id},
    )
