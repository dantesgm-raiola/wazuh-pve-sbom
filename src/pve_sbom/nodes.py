"""Works out which Proxmox nodes to scan.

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
import json
import logging

from pve_sbom.config import section
from pve_sbom.ssh import Node, SSHError

log = logging.getLogger(__name__)


def static_nodes(cfg: dict) -> list[Node]:
    return [Node(host=str(n["host"]), name=n.get("name")) for n in section(cfg, "proxmox").get("nodes") or []]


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
        except (SSHError, ValueError) as e:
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
