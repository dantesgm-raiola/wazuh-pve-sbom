"""The collection itself: what pve-sbom reads on a Proxmox node, independent of how it gets there.

`scan_node(run, ...)` takes a `run(command, timeout) -> stdout` function and reads, on one node:
  - the Proxmox VE release (`pveversion`),
  - the node's own packages (packages.COLLECT_SCRIPT),
  - the guest list (`qm list`, `pct list`),
  - the packages of every running guest, entered from the node: `pct exec` for containers,
    `qm guest exec` for VMs (needs qemu-guest-agent in the VM). Nothing is installed in guests.

The ssh scanner passes a `run` that goes over SSH; the push node runner one that runs locally.
Same commands, same parsing, same NodeReport.

A `run` raises CommandError. `transport=True` means the node itself was lost (e.g. the SSH
connection dropped), not that one command failed on it: the scan stops and the node is reported
as failed, so none of its data is pruned.
"""
import json
import re
import shlex
from typing import Callable

from pve_sbom.packages import COLLECT_SCRIPT, CollectError, parse_inventory
from pve_sbom.scanners.report import GuestReport, NodeReport
from pve_sbom.timeutil import now_iso

Run = Callable[..., str]   # run(command: str, timeout: int | None = None) -> stdout

_VERSION_RE = re.compile(r"pve-manager/(\d+(?:\.\d+)*)")


class CommandError(RuntimeError):
    def __init__(self, message: str, transport: bool = False):
        super().__init__(message)
        self.transport = transport


def parse_pveversion(output: str) -> str:
    m = _VERSION_RE.search(output)
    if not m:
        raise ValueError(f"no pve-manager version in output: {output.strip()[:200]!r}")
    return m.group(1)


def parse_cluster_status(text: str) -> tuple[str | None, list[dict]]:
    """`pvesh get /cluster/status --output-format json` -> (cluster name or None, node entries).
    A standalone (non-clustered) node reports only its own node entry."""
    cluster, members = None, []
    for entry in json.loads(text):
        if entry.get("type") == "cluster":
            cluster = entry.get("name")
        elif entry.get("type") == "node":
            members.append({"name": entry.get("name"), "ip": entry.get("ip"),
                            "local": bool(entry.get("local")), "online": bool(entry.get("online", 1))})
    return cluster, members


def parse_qm_list(text: str) -> list[GuestReport]:
    """`qm list`: VMID NAME STATUS MEM(MB) BOOTDISK(GB) PID"""
    out = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3 and parts[0].isdigit():
            out.append(GuestReport(parts[0], parts[1], parts[2], "qemu_vm"))
    return out


def parse_pct_list(text: str) -> list[GuestReport]:
    """`pct list`: VMID Status Lock Name - Lock is usually blank, so the name is the last column."""
    out = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[0].isdigit():
            out.append(GuestReport(parts[0], parts[-1] if len(parts) >= 3 else None, parts[1], "lxc_ct"))
    return out


def parse_qm_guest_exec(raw: str) -> str:
    """`qm guest exec` prints JSON on success, plain text on agent errors."""
    try:
        result = json.loads(raw)
    except json.JSONDecodeError:
        raise CollectError(raw.strip()[:200] or "qm guest exec returned nothing")
    if result.get("out-truncated"):
        raise CollectError("guest agent truncated the output; package list incomplete")
    if result.get("exitcode") not in (0, None):
        raise CollectError(f"exit {result.get('exitcode')}: {str(result.get('err-data', ''))[:200]}")
    return result.get("out-data", "")


def exec_in_guest(run: Run, guest: GuestReport, script: str, timeout: int) -> str:
    cmd = f"sh -c {shlex.quote(script)}"
    if guest.kind == "qemu_vm":
        return parse_qm_guest_exec(run(f"qm guest exec {guest.vmid} --timeout {timeout} -- {cmd}", timeout + 30))
    return run(f"pct exec {guest.vmid} -- {cmd}", timeout + 30)


def _local_error(e: Exception) -> str:
    """Message for a failure of one command; re-raises if the node itself was lost."""
    if isinstance(e, CommandError) and e.transport:
        raise e
    return str(e)


def scan_node(run: Run, name: str, cluster: str | None, guest_timeout: int = 60,
              collected_at: str | None = None) -> NodeReport:
    report = NodeReport(name=name, cluster=cluster, collected_at=collected_at or now_iso())
    try:
        try:
            report.pve_version = parse_pveversion(run("pveversion", 60))
        except (CommandError, ValueError) as e:
            report.pve_version_error = _local_error(e)
        try:
            report.host = parse_inventory(run(COLLECT_SCRIPT))
        except (CommandError, CollectError) as e:
            report.host_error = _local_error(e)
        try:
            guests = parse_qm_list(run("qm list", 60)) + parse_pct_list(run("pct list", 60))
        except CommandError as e:
            report.guests_error = _local_error(e)
            return report
        for g in guests:
            if g.status != "running":
                continue
            try:
                g.inventory = parse_inventory(exec_in_guest(run, g, COLLECT_SCRIPT, guest_timeout))
            except (CommandError, CollectError) as e:
                g.error = _local_error(e)
        report.guests = guests
    except CommandError as e:
        report.failure = str(e)
    return report
