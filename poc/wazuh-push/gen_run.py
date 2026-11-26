#!/usr/bin/env python3
"""Simulate one pve-sbom-collect run on a Proxmox node and append it, in one write, to the NDJSON
file the Wazuh agent tails. Built from the real collector output in tests/fixtures/collect_*.txt.

Record types (one JSON object per line, all with "pve_sbom": 1):
  run_start  run_id, node, cluster, pveversion, guests[] (every guest, running or not)
  guest      run_id, vmid, kind, name, os_release, manager, chunks, error
  pkgs       run_id, vmid, seq, of, lines   ("lines" = raw COLLECT_SCRIPT package lines)
  run_end    run_id, records, guest_errors, ok
Every record also carries "n" (1-based position in the run) so the reader can check order and gaps.

Examples:
  gen_run.py --guests 3 --pkgs 200 --out inventory.ndjson
  gen_run.py --guests 30 --pkgs 3000 --chunk-bytes 32768 --out inventory.ndjson   # ~7 MB, ~230 lines
  gen_run.py --probe 65000 65400 --out inventory.ndjson     # single lines of exact byte lengths
"""
import argparse
import datetime as dt
import json
import os
import random
import sys
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures"
MARKER = "@@pve-sbom-packages@@"
OSES = ["debian_trixie", "ubuntu_24_04", "alpine_3_20", "ubi9"]


def load_fixture(name):
    text = (FIXTURES / f"collect_{name}.txt").read_text()
    os_release, rest = text.split(MARKER, 1)
    lines = rest.strip("\n").splitlines()
    return os_release.strip("\n") + "\n", lines[0].strip(), lines[1:]


def synth_line(manager, i, rnd):
    """A fake package line in the format of `manager`, plausible in length."""
    name = f"lib{rnd.choice(['xml', 'gtk', 'perl', 'python3', 'ssl', 'krb5', 'icu', 'gnutls'])}-mod{i:05d}"
    ver = f"{rnd.randint(0, 9)}.{rnd.randint(0, 40)}.{rnd.randint(0, 99)}-{rnd.randint(1, 9)}"
    if manager == "dpkg":
        return f"installed\t{name}\t{ver}+deb13u{rnd.randint(1, 9)}\t{name.split('-')[0]} ({ver})"
    if manager == "rpm":
        return f"{name}\t{ver}.el9_{rnd.randint(1, 6)}\t{name}-{ver}.el9_{rnd.randint(1, 6)}.src.rpm"
    return f"{name}-{ver.replace('-', '-r')} x86_64 {{{name.split('-')[0]}}} (MIT) [installed]"


def chunk_lines(lines, budget):
    """Split package lines into groups whose JSON-escaped size stays within `budget` bytes."""
    chunks, cur, size = [], [], 0
    for ln in lines:
        cost = len(json.dumps(ln + "\n")) - 2
        if cur and size + cost > budget:
            chunks.append(cur)
            cur, size = [], 0
        cur.append(ln)
        size += cost
    if cur:
        chunks.append(cur)
    return chunks


def dumps(rec):
    return json.dumps(rec, separators=(",", ":"), ensure_ascii=False)


def build_run(a):
    rnd = random.Random(a.seed)
    now = dt.datetime.now(dt.timezone.utc)
    run_id = a.run_id or f"{a.node}-{now:%Y%m%dT%H%M%S}{now.microsecond // 1000:03d}Z"
    fixtures = {o: load_fixture(o) for o in OSES}
    guests = []
    for g in range(a.guests):
        vmid = str(100 + g)
        status = "stopped" if g < a.stopped else "running"
        guests.append({"vmid": vmid, "kind": "lxc_ct" if g % 2 else "qemu_vm",
                       "name": f"guest{vmid}", "status": status})
    recs = [{"pve_sbom": 1, "type": "run_start", "run_id": run_id, "node": a.node,
             "cluster": a.cluster, "pveversion": "pve-manager/9.1.1/42db4a6cf33dac83 (running kernel: 6.17.2-1-pve)",
             "started": now.isoformat(), "guests": guests}]
    guest_errors = 0
    # Overhead of a pkgs record without its "lines" value, so the whole line stays <= chunk_bytes.
    overhead = len(dumps({"pve_sbom": 1, "type": "pkgs", "run_id": run_id, "vmid": "9999",
                          "seq": 9999, "of": 9999, "n": 999999, "lines": ""}))
    for g, guest in enumerate(guests):
        if guest["status"] != "running":
            continue
        os_name = OSES[g % len(OSES)]
        os_release, manager, real = fixtures[os_name]
        base = {"pve_sbom": 1, "type": "guest", "run_id": run_id, "vmid": guest["vmid"],
                "kind": guest["kind"], "name": guest["name"]}
        if g - a.stopped < a.errors:
            guest_errors += 1
            recs.append({**base, "os_release": None, "manager": None, "chunks": 0,
                         "error": "qm guest exec: QEMU guest agent is not running"})
            continue
        lines = list(real[: a.pkgs])
        i = 0
        while len(lines) < a.pkgs:
            lines.append(synth_line(manager, i, rnd))
            i += 1
        chunks = chunk_lines(lines, a.chunk_bytes - overhead)
        recs.append({**base, "os_release": os_release, "manager": manager, "chunks": len(chunks), "error": None})
        for seq, c in enumerate(chunks, 1):
            recs.append({"pve_sbom": 1, "type": "pkgs", "run_id": run_id, "vmid": guest["vmid"],
                         "seq": seq, "of": len(chunks), "lines": "\n".join(c) + "\n"})
    recs.append({"pve_sbom": 1, "type": "run_end", "run_id": run_id, "records": 0,
                 "guest_errors": guest_errors, "ok": True})
    recs[-1]["records"] = len(recs)
    for n, r in enumerate(recs, 1):
        r["n"] = n
    return run_id, [dumps(r) for r in recs]


def probe_lines(a):
    """One pkgs-like record per requested size, padded so the JSON line is exactly that many bytes
    (newline not counted)."""
    run_id = a.run_id or f"probe-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%S}"
    out = []
    for k, size in enumerate(a.probe, 1):
        rec = {"pve_sbom": 1, "type": "probe", "run_id": run_id, "n": k, "size": size, "lines": ""}
        pad = size - len(dumps(rec))
        if pad < 0:
            sys.exit(f"size {size} too small")
        # Deterministic, checkable payload: repeating alphabet, ends with a sentinel.
        body = ("abcdefghijklmnopqrstuvwxyz0123456789" * (pad // 36 + 1))[:pad]
        if pad >= 5:
            body = body[:-5] + "<END>"
        rec["lines"] = body
        line = dumps(rec)
        assert len(line.encode()) == size, (len(line), size)
        out.append(line)
    return run_id, out


def append_all(path, lines):
    data = ("\n".join(lines) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
    finally:
        os.close(fd)
    return len(data)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--guests", type=int, default=3)
    p.add_argument("--pkgs", type=int, default=200, help="packages per running guest")
    p.add_argument("--chunk-bytes", type=int, default=32768, help="max bytes per pkgs line")
    p.add_argument("--stopped", type=int, default=0, help="first N guests are stopped")
    p.add_argument("--errors", type=int, default=0, help="next N running guests fail to collect")
    p.add_argument("--node", default="pve1")
    p.add_argument("--cluster", default="lab")
    p.add_argument("--run-id")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--probe", type=int, nargs="+", help="emit probe lines of these exact sizes instead")
    p.add_argument("--out", help="NDJSON file to append to (default: stdout)")
    p.add_argument("--keep", help="also write the run alone to this file (for byte-for-byte checks)")
    a = p.parse_args()

    run_id, lines = probe_lines(a) if a.probe else build_run(a)
    if a.keep:
        Path(a.keep).write_text("\n".join(lines) + "\n")
    if a.out:
        nbytes = append_all(a.out, lines)
    else:
        sys.stdout.write("\n".join(lines) + "\n")
        nbytes = sum(len(x) + 1 for x in lines)
    print(json.dumps({"run_id": run_id, "records": len(lines), "bytes": nbytes,
                      "max_line": max(len(x.encode()) for x in lines),
                      "written_at": dt.datetime.now(dt.timezone.utc).isoformat()}), file=sys.stderr)


if __name__ == "__main__":
    main()
