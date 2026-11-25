"""Collector `guests`: installed packages of every running VM and LXC container, collected from
the Proxmox node - nothing is installed inside the guests.

  - LXC: `pct exec <ctid> -- sh -c ...` enters the container from the node; nothing needed inside.
  - VM:  `qm guest exec <vmid> -- sh -c ...` needs qemu-guest-agent running in the VM. A VM
         without it is recorded with a collect_error, not treated as a node failure.
  - Stopped guests are not entered; their last collected inventory is kept and marked stopped.

Asset ids are `proxmox-guest:<cluster or node>:<vmid>` - VMIDs are unique cluster-wide, so a
guest keeps its identity (and its findings' first_seen) across live migration.
"""
import json
import logging
import shlex
from dataclasses import dataclass

from pve_sbom import indices
from pve_sbom.config import section
from pve_sbom.machines import identity, machine_doc, package_docs, prune_assets, prune_missing_guests
from pve_sbom.packages import COLLECT_SCRIPT, CollectError, parse_inventory
from pve_sbom.ssh import Node, SSHError

log = logging.getLogger(__name__)
NAME = "guests"


@dataclass(frozen=True)
class Guest:
    vmid: str
    name: str | None
    status: str
    kind: str  # qemu_vm | lxc_ct


def parse_qm_list(text: str) -> list[Guest]:
    """`qm list`: VMID NAME STATUS MEM(MB) BOOTDISK(GB) PID"""
    out = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3 and parts[0].isdigit():
            out.append(Guest(parts[0], parts[1], parts[2], "qemu_vm"))
    return out


def parse_pct_list(text: str) -> list[Guest]:
    """`pct list`: VMID Status Lock Name - Lock is usually blank, so the name is the last column."""
    out = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[0].isdigit():
            out.append(Guest(parts[0], parts[-1] if len(parts) >= 3 else None, parts[1], "lxc_ct"))
    return out


def list_guests(ssh, node: Node) -> list[Guest]:
    return parse_qm_list(ssh.run(node, "qm list")) + parse_pct_list(ssh.run(node, "pct list"))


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


def exec_in_guest(ssh, node: Node, guest: Guest, script: str, timeout: int) -> str:
    cmd = f"sh -c {shlex.quote(script)}"
    if guest.kind == "qemu_vm":
        return parse_qm_guest_exec(ssh.run(node, f"qm guest exec {guest.vmid} --timeout {timeout} -- {cmd}",
                                           timeout=timeout + 30))
    return ssh.run(node, f"pct exec {guest.vmid} -- {cmd}", timeout=timeout + 30)


def guest_asset_id(node: Node, guest: Guest) -> str:
    return f"proxmox-guest:{node.cluster or node.label}:{guest.vmid}"


def run(ctx) -> None:
    timeout = int(section(ctx.cfg, "proxmox").get("guest_exec_timeout", 60))
    now, store = ctx.started, ctx.store
    node_failures, guest_errors, written, write_errors = [], 0, 0, 0

    for node in ctx.nodes():
        try:
            guests = list_guests(ctx.ssh, node)
        except SSHError as e:
            node_failures.append(str(e))
            continue

        pkg_docs, machine_docs, collected = [], [], []
        for g in guests:
            ident = identity(asset_id=guest_asset_id(node, g), cluster=node.cluster, parent_host=node.label,
                             machine_kind=g.kind, guest_id=g.vmid, guest_name=g.name)
            if g.status != "running":
                machine_docs.append((ident["asset_id"], {**ident, "status": g.status, "last_checked": now}))
                continue
            try:
                inv = parse_inventory(exec_in_guest(ctx.ssh, node, g, COLLECT_SCRIPT, timeout))
            except (SSHError, CollectError) as e:
                guest_errors += 1
                log.warning("%s/%s (%s): %s", node.label, g.vmid, g.name, e)
                machine_docs.append((ident["asset_id"], machine_doc(ident, now, error=str(e), status=g.status)))
                continue
            pkg_docs += package_docs(ident, inv, now)
            machine_docs.append((ident["asset_id"], machine_doc(ident, now, inv=inv, status=g.status)))
            collected.append(ident["asset_id"])

        w1, e1 = store.bulk_upsert(indices.PACKAGES, pkg_docs)
        w2, e2 = store.bulk_upsert(indices.MACHINES, machine_docs)
        written, write_errors = written + w1, write_errors + e1 + e2
        if e1 == 0 and e2 == 0:
            pruned = prune_assets(store, collected, now) + prune_missing_guests(store, node.label, [g.vmid for g in guests])
        else:
            pruned = 0
        log.info("%s: %d guests (%d running), %d package docs, %d stale docs pruned",
                 node.label, len(guests), sum(g.status == "running" for g in guests), len(pkg_docs), pruned)

    for f in node_failures:
        log.error(f)
    log.info("guests: %d package docs written, %d guest collection errors, %d node failures",
             written, guest_errors, len(node_failures))
    store.report_status(NAME, ok=not node_failures and write_errors == 0, records=written,
                        error="; ".join(node_failures) or None)
    if node_failures or write_errors:
        raise RuntimeError(f"{len(node_failures)} node failures, {write_errors} write errors")
