"""Wazuh agent groups: the node list for the ssh scanner (`nodes`, a node source) and the agent
list for the wazuh-agent scanner and the mirror (`agents_in_group`).

Agents are listed from `wazuh-states-inventory-system`; each one's address is its first IPv4 on
`wazuh.management_interface` (default vmbr0, Proxmox's default management bridge) from
`wazuh-states-inventory-networks`. Agent hostnames are not used as addresses because they often
don't resolve from wherever pve-sbom runs. A missing read permission on these indices raises
(HTTP 403) instead of silently returning no nodes.
"""
import logging

from pve_sbom.config import section
from pve_sbom.scanners.ssh.nodes import Node

log = logging.getLogger(__name__)
SYSTEM_INDEX = "wazuh-states-inventory-system"
NETWORKS_INDEX = "wazuh-states-inventory-networks"


def agents_in_group(store, group: str) -> list[dict]:
    """[{"agent_id", "agent_name"}] for every agent carrying `group`."""
    agents, seen = [], set()
    for doc in store.search_all(SYSTEM_INDEX, {"term": {"wazuh.agent.groups": group}}):
        agent = doc["wazuh"]["agent"]
        if agent["id"] not in seen:
            seen.add(agent["id"])
            agents.append({"agent_id": agent["id"], "agent_name": agent["name"]})
    return agents


def agent_ip(store, agent_id: str, interface: str) -> str | None:
    """First IPv4 on `interface`. IPv6 is skipped: link-local addresses are useless as targets."""
    for doc in store.search_all(NETWORKS_INDEX, {"bool": {"filter": [
            {"term": {"wazuh.agent.id": agent_id}}, {"term": {"interface.name": interface}}]}}):
        for ip in (doc.get("network") or {}).get("ip") or []:
            if ":" not in ip:
                return ip
    return None


def nodes(ctx) -> list[Node]:
    """Node source registered on the Context when wazuh.enabled is true."""
    cfg = section(ctx.cfg, "wazuh")
    group, interface = cfg["agent_group"], cfg.get("management_interface", "vmbr0")
    found = []
    for agent in agents_in_group(ctx.store, group):
        ip = agent_ip(ctx.store, agent["agent_id"], interface)
        if ip:
            found.append(Node(host=ip, name=agent["agent_name"]))
        else:
            log.warning("agent %s (%s) has no IPv4 on %s, not scanned", agent["agent_name"], agent["agent_id"], interface)
    log.info("wazuh: %d node(s) from agent group %r", len(found), group)
    return found
