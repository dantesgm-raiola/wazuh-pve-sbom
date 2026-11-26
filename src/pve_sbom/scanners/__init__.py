"""Scanners: how pve-sbom gets at what is installed on the Proxmox nodes and their guests.

  ssh   (default) pve-sbom connects to every node over SSH and runs the collection there.
        Package pve_sbom.scanners.ssh.
  push  The node runs the same collection itself, on a timer, and ships the result as NDJSON
        lines through whatever already moves lines off the node. pve_sbom.scanners.push holds
        the node-side runner and the line format; the scanner that reads the shipped runs back
        comes from an extension, because it depends on the transport.

Every scanner returns one NodeReport per node (report.py), built by the same collection code
(collect.py), so the data is identical whichever scanner is used. pve_sbom.inventory writes it.
Why ssh is the default: docs/decisions/0001-ssh-default-scanner.md.

This package, report.py, collect.py and push/ use only the standard library: they also run on
the Proxmox nodes (see push/node.py).
"""
from dataclasses import dataclass
from typing import Callable

DEFAULT = "ssh"


@dataclass(frozen=True)
class Scanner:
    name: str
    scan: Callable[["Context"], list]   # ctx -> list[NodeReport]
    description: str = ""
