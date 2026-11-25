"""pve-sbom: agentless package inventory and CVE correlation for Proxmox VE.

Works on its own against any OpenSearch cluster. Vulnerability feeds are fetched through the
int_sources package; optional add-ons plug in through pve_sbom.extensions.
"""

__version__ = "0.1.0"
USER_AGENT = f"pve-sbom/{__version__}"
