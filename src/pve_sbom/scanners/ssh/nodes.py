"""Works out which Proxmox nodes the ssh scanner connects to.

Sources, in order:
  1. `proxmox.nodes` in config.yml
  2. node sources added by enabled extensions (see pve_sbom.extensions)
  3. cluster expansion (`proxmox.discover_cluster`, default on): each seed node is asked for its
     cluster membership with `pvesh get /cluster/status`, so listing one node per cluster is
     enough. The addresses pvesh reports are the corosync link addresses, which are often on a
     cluster-only network; with `proxmox.jump_through_seed` (default on) the other members are
     reached through the seed node, which can always route to them. On a Proxmox cluster root's
     authorized_keys is shared by every node, so the same key works for all of them.
"""
import logging
from dataclasses import dataclass

from pve_sbom.config import section
from pve_sbom.scanners.collect import CommandError, parse_cluster_status

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Node:
    """A Proxmox VE node to connect to."""
    host: str                  # address ssh connects to
    name: str | None = None    # Proxmox node name, when known
    cluster: str | None = None
    jump: str | None = None    # reach `host` through this node (ProxyCommand), for cluster-network IPs

    @property
    def label(self) -> str:
        return self.name or self.host


def static_nodes(cfg: dict) -> list[Node]:
    return [Node(host=str(n["host"]), name=n.get("name")) for n in section(cfg, "proxmox").get("nodes") or []]


def resolve_nodes(ctx) -> list[Node]:
    proxmox = section(ctx.cfg, "proxmox")
    seeds = static_nodes(ctx.cfg)
    for source in ctx.node_sources:
        seeds += source(ctx)

    # dedupe seeds by address, first one wins (config.yml before discovered)
    by_host: dict[str, Node] = {}
    for n in seeds:
        by_host.setdefault(n.host, n)
    seeds = list(by_host.values())

    if not proxmox.get("discover_cluster", True):
        return seeds

    via_jump = proxmox.get("jump_through_seed", True)
    result: dict[str, Node] = {}   # keyed by node name (or address when the name is unknown)
    seed_by_name = {n.name: n for n in seeds if n.name}

    for seed in seeds:
        if seed.host in {n.host for n in result.values()} or (seed.name and seed.name in result):
            continue  # already covered by an earlier seed's cluster
        try:
            cluster, members = parse_cluster_status(
                ctx.ssh.run(seed, "pvesh get /cluster/status --output-format json", timeout=30))
        except (CommandError, ValueError) as e:
            log.warning("cluster discovery via %s failed, scanning it alone: %s", seed.label, e)
            result.setdefault(seed.name or seed.host, seed)
            continue

        for m in members:
            if not m["name"] or m["name"] in result:
                continue
            if m["local"]:
                node = Node(host=seed.host, name=m["name"], cluster=cluster, jump=seed.jump)
            elif m["name"] in seed_by_name or m["ip"] in by_host:
                # also configured/discovered directly - keep that address, no jump needed
                direct = seed_by_name.get(m["name"]) or by_host[m["ip"]]
                node = Node(host=direct.host, name=m["name"], cluster=cluster, jump=direct.jump)
            elif not m["ip"]:
                log.warning("cluster member %s has no address in /cluster/status, skipping", m["name"])
                continue
            else:
                node = Node(host=m["ip"], name=m["name"], cluster=cluster,
                            jump=seed.host if via_jump else None)
            if not m["online"]:
                log.warning("cluster member %s is offline, it will likely fail", m["name"])
            result[m["name"]] = node

    nodes = list(result.values())
    log.info("scanning %d node(s): %s", len(nodes), ", ".join(n.label for n in nodes))
    return nodes
