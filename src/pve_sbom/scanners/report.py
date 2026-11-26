"""What one scan found on one node. Produced by every scanner, consumed by pve_sbom.inventory."""
from dataclasses import dataclass, field

from pve_sbom.packages import Inventory


@dataclass
class GuestReport:
    vmid: str
    name: str | None
    status: str                       # running | stopped | ...
    kind: str                         # qemu_vm | lxc_ct
    inventory: Inventory | None = None
    error: str | None = None          # set when a running guest could not be read


@dataclass
class NodeReport:
    name: str                         # Proxmox node name (or address when unknown)
    cluster: str | None
    collected_at: str                 # when the node was read (ISO 8601, UTC)
    pve_version: str | None = None
    pve_version_error: str | None = None
    host: Inventory | None = None     # the node's own packages
    host_error: str | None = None
    guests: list[GuestReport] | None = None   # None: the guest list could not be read
    guests_error: str | None = None
    failure: str | None = None        # the node could not be scanned at all: keep its old data
    extra: dict = field(default_factory=dict)   # scanner-specific details (e.g. run id)
