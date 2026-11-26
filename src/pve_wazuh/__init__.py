"""pve-wazuh: the Wazuh add-on for pve-sbom. Enabled with `wazuh.enabled: true` in config.yml.

Everything pve-sbom does with Wazuh lives here. pve-sbom itself only defines generic hooks
(pve_sbom.extensions); this package fills them, registered as the `wazuh` entry point in the
`pve_sbom.extensions` group (pyproject.toml):

  - discovery: scan every Wazuh agent in an agent group, addressed by its IP on a given network
    interface, so new Proxmox nodes are picked up when they are enrolled in Wazuh.
  - mirror (`proxmox.host_packages: wazuh`): reuse the package inventory and vulnerability
    findings Wazuh already has for the nodes, instead of collecting them again.
  - agent_scanner (`proxmox.scanner: wazuh-agent`): read the scans the nodes push through their
    Wazuh agent, instead of pve-sbom connecting to the nodes over SSH. Not the default; see
    docs/decisions/0001-ssh-default-scanner.md.

All of them read Wazuh 5 indices on the indexer (wazuh-states-inventory-system/-networks/
-packages, wazuh-states-vulnerabilities, and the agent scanner's events stream), not the Wazuh
server API, so the OpenSearch user needs read access to them (deploy/opensearch-role-wazuh.json).
"""
from pve_sbom.config import ConfigError, section
from pve_sbom.extensions import Extension, HostPackageSource
from pve_wazuh import agent_scanner, discovery, mirror

SECTION = "wazuh"


def validate(cfg: dict) -> None:
    if not section(cfg, SECTION).get("agent_group"):
        raise ConfigError("wazuh.enabled: true requires wazuh.agent_group")


extension = Extension(
    name=SECTION,
    validate=validate,
    scanners={agent_scanner.NAME: agent_scanner.SCANNER},
    node_sources=(discovery.nodes,),
    host_package_sources={"wazuh": HostPackageSource(mirror.NAME, "Node Packages (Wazuh)", mirror.run)},
)
