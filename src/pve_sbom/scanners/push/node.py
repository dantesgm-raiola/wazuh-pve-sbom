"""Node-side runner for push scanners. Runs on a Proxmox node, as root, on a timer:

    python3 /usr/local/lib/pve-sbom/pve-sbom-node.pyz            # one run, appended to the default file
    python3 pve-sbom-node.pyz --output -                          # print the run instead

It does exactly what the ssh scanner does on a node (scanners.collect.scan_node), with commands
run locally instead of over SSH, then appends the whole run in one write to an NDJSON file that a
shipper forwards (e.g. an agent's log collector; the extension that reads the runs back documents
its setup). The file is truncated
before a run once it would grow past --max-file-bytes; shippers that follow a file by offset
handle in-place truncation, and assemble() on the reading side rejects anything partial.

Standard library only (runs on the node's system python3, nothing installed).
"""
import argparse
import datetime as dt
import json
import os
import secrets
import socket
import subprocess
import sys

from pve_sbom.scanners.collect import CommandError, parse_cluster_status, scan_node
from pve_sbom.scanners.push import records

DEFAULT_OUTPUT = "/var/lib/pve-sbom/push/inventory.ndjson"
DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024


def local_run(command: str, timeout: int | None = None) -> str:
    timeout = timeout or 120
    summary = command.strip().splitlines()[0][:60] if command.strip() else command
    try:
        r = subprocess.run(["sh", "-c", command], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        raise CommandError(f"{summary!r} timed out after {timeout}s") from e
    if r.returncode != 0:
        raise CommandError(f"{summary!r} exited {r.returncode}: {r.stderr.strip()[:300]}")
    return r.stdout


def identify(run=local_run) -> tuple[str, str | None]:
    """(node name, cluster name) from pvesh; the short hostname when that fails."""
    try:
        cluster, members = parse_cluster_status(run("pvesh get /cluster/status --output-format json", 30))
        local = next(m for m in members if m["local"])
        return local["name"], cluster
    except (CommandError, ValueError, StopIteration):
        return socket.gethostname().split(".")[0], None


def append_run(path: str, lines: list[str], max_file_bytes: int) -> int:
    """Appends the run with one write loop on an O_APPEND fd; returns bytes written."""
    os.makedirs(os.path.dirname(path) or ".", mode=0o750, exist_ok=True)
    data = ("\n".join(lines) + "\n").encode()
    try:
        if os.path.getsize(path) + len(data) > max_file_bytes:
            os.truncate(path, 0)
    except FileNotFoundError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
    finally:
        os.close(fd)
    return len(data)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pve-sbom-node", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--output", default=DEFAULT_OUTPUT, help=f"NDJSON file to append to, or - (default {DEFAULT_OUTPUT})")
    p.add_argument("--chunk-bytes", type=int, default=records.DEFAULT_CHUNK_BYTES,
                   help="max bytes per line (keep under the shipper's event size limit)")
    p.add_argument("--guest-timeout", type=int, default=60, help="seconds per guest command")
    p.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES)
    a = p.parse_args(argv)

    name, cluster = identify()
    report = scan_node(local_run, name, cluster, a.guest_timeout)
    now = dt.datetime.now(dt.timezone.utc)
    # random suffix: two runs started in the same millisecond must never share an id, or the
    # reader would treat their lines as one run
    run_id = f"{name}-{now:%Y%m%dT%H%M%S}{now.microsecond // 1000:03d}Z-{secrets.token_hex(3)}"
    lines = records.encode(report, run_id, a.chunk_bytes)
    if a.output == "-":
        sys.stdout.write("\n".join(lines) + "\n")
        written = sum(len(x) + 1 for x in lines)
    else:
        written = append_run(a.output, lines, a.max_file_bytes)
    guests = report.guests or []
    print(json.dumps({"run_id": run_id, "node": name, "cluster": cluster, "lines": len(lines), "bytes": written,
                      "guests": len(guests), "guest_errors": sum(1 for g in guests if g.error),
                      "host_error": report.host_error, "guests_error": report.guests_error}), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
