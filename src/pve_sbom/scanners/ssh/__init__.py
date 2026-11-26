"""Scanner `ssh` (the default): pve-sbom connects to every node and runs the collection there.

  nodes.py      which nodes: proxmox.nodes, extension node sources, cluster expansion via pvesh
  transport.py  the ssh binary: one multiplexed connection per node, transport vs command errors

Nothing is installed on the nodes or in the guests. Needs root SSH to the nodes (qm and pct need
root); on a Proxmox cluster root's authorized_keys is shared, so adding the key once is enough.

Nodes are scanned `proxmox.parallel_nodes` at a time (default 4); guests within a node one by one,
so a node never runs more than one guest command at a time.
"""
import logging
from concurrent.futures import ThreadPoolExecutor

from pve_sbom.config import section
from pve_sbom.scanners import Scanner
from pve_sbom.scanners.collect import scan_node
from pve_sbom.scanners.report import NodeReport

log = logging.getLogger(__name__)
NAME = "ssh"


def scan(ctx) -> list[NodeReport]:
    proxmox = section(ctx.cfg, "proxmox")
    guest_timeout = int(proxmox.get("guest_exec_timeout", 60))
    workers = max(1, int(proxmox.get("parallel_nodes", 4)))
    nodes = ctx.nodes()

    def one(node):
        report = scan_node(lambda command, timeout=None: ctx.ssh.run(node, command, timeout),
                           node.label, node.cluster, guest_timeout)
        report.extra["address"] = node.host
        log.info("%s: scanned (%s)", node.label, report.failure or
                 f"{len(report.guests or [])} guests, {sum(1 for g in report.guests or [] if g.error)} guest errors")
        return report

    with ThreadPoolExecutor(min(workers, len(nodes) or 1)) as pool:
        return list(pool.map(one, nodes))


SCANNER = Scanner(NAME, scan, "pve-sbom connects to each node over SSH and reads it on the spot")
