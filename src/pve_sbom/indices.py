"""OpenSearch index names. All share one prefix (env PVE_SBOM_INDEX_PREFIX, default "pve-sbom").

Indices are created on first write with OpenSearch's default dynamic mapping, so every string
field is `text` with a `.keyword` sub-field. Aggregations, sorting and exact term queries must use
the `.keyword` variant; the bundled dashboards already do.
"""
import os

PREFIX = os.environ.get("PVE_SBOM_INDEX_PREFIX", "pve-sbom")


def index(name: str) -> str:
    return f"{PREFIX}-{name}"


CATALOG = index("catalog")      # known vulnerabilities (NVD / OSV)
INVENTORY = index("inventory")  # Proxmox VE platform version per node
PACKAGES = index("packages")    # one doc per (machine, package)
MACHINES = index("machines")    # one summary doc per node / guest
MATCHES = index("matches")      # findings: (machine, vulnerability)
SBOM = index("sbom")            # per-package version spread across the fleet
STATUS = index("status")        # last-run health, one doc per collector

ALL = [CATALOG, INVENTORY, PACKAGES, MACHINES, MATCHES, SBOM, STATUS]
