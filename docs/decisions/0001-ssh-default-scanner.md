# 0001 — SSH is the default scanner; the Wazuh agent is an option

Status: accepted, 2026-11-25. Revisit on the triggers at the end.

## The question

pve-sbom has to run commands on every Proxmox node, as root: `pveversion`, the package list,
`qm list`/`pct list`, and, for every running guest, `pct exec` or `qm guest exec`. The nodes
already run a Wazuh 5 agent. So should pve-sbom connect to the nodes itself over SSH, or should
the nodes push their data through the agent?

## Options

| | **`ssh`** | **`wazuh-agent`** (push) |
|---|---|---|
| How | pve-sbom connects to each node over SSH and reads it on the spot | each node scans itself on a timer; the Wazuh agent ships the result as log lines; pve-sbom reads them from the indexer |
| On the nodes | nothing | a one-file runner + systemd timer (and the agent) |
| On Wazuh | nothing | a custom decoder, output and data stream on the manager/indexer |
| Runs when | pve-sbom wants (the inventory stage) | the node's timer fires |
| Failure details | immediate and exact, per guest | after the fact: a run is used only if all of its lines arrived |
| Access into the hypervisors | root SSH key | none |
| Depends on | SSH reachability | the Wazuh manager and indexer being up |

**Not an option: running the command through the agent on demand.** Wazuh 5 has no such channel.
The agent accepts only four kinds of task from the manager (active response, restart, reload,
upgrade). Active Response runs only pre-installed scripts, is started only by an indexer alerting
monitor, and returns nothing ("the manager never learns what came of it"). There is no
run-command API endpoint. Checked against the v5.0.0-rc2 source; details and sources in
[`../wazuh5-agent-collection.md`](../wazuh5-agent-collection.md). So the agent can only be a
**push** transport, and that is what the `wazuh-agent` scanner is.

## Decision

**`ssh` is the default. `wazuh-agent` is available for deployments that forbid inbound root SSH
to the hypervisors, and is selected with `proxmox.scanner: wazuh-agent`.**

Both scanners run the same collection code (`pve_sbom.scanners.collect`), so they produce the same
documents. Choosing one is a transport decision, not a data decision.

## Why: evidence

### Measured: the SSH scanner on a real cluster

A real 7-node test cluster: Proxmox VE 9.1.4–9.2.4, 95 guests (48 running, 47 stopped). Runs
from a workstation against a throwaway OpenSearch, 2026-11-25. Every check compared the indexed
data with ground truth read separately from the nodes: `qm list`/`pct list`, and `dpkg-query` run
directly on a node and in a container.

| | Run 1 (first version) | Run 3 (this version: one connection per node, 4 nodes in parallel) |
|---|---|---|
| Nodes found from one seed | 7/7 | 7/7 |
| Node packages | 7/7 nodes, 7,345 packages | 7/7 nodes, 7,345 packages |
| Running guests read | 42/48 | 43/48 |
| Guest errors | 6: 2 SSH timeouts on one node, 4 caused by the guests themselves | 5: the same 4, plus one container that timed out (90 s) while the busiest node was overloaded |
| Inventory stage time | ~5 min 55 s | 6 min 18 s: six nodes done in 37 s, the busiest node alone 5 min 50 s |
| SSH handshakes | ~140 | ~7 (one per node) + the masters' jump through the seed node |
| Checks against ground truth | 23/23 | 25/25, including: all 300 sampled run-1 findings kept their `first_seen` across the code change |

**Time is set by the busiest node, not by SSH.** The busiest node had a load average of 30–39 on 24 cores, and
a single `pct exec` there takes 3–4 s even when run by hand, so its 35 running guests take
minutes one after another. One connection per node removed the handshakes (and with them the
timeouts on one node) but can't speed up `pct exec` itself. A push runner on that node would spend the same time,
just on its own timer. Entering several guests of one node at once would be faster, but adds load
to a hypervisor that is already the bottleneck, so it isn't done.

The four errors present in every run are caused by the guests, not the transport, and a push
scanner hits them identically, because it runs the same `pct exec` / `qm guest exec` on the node:
- a Home Assistant OS VM has no standard package manager,
- two VMs have no `qemu-guest-agent`,
- one VM makes Proxmox's own `qm guest exec` crash ("Wide character in die",
  PVE/RESTHandler.pm).

The only failure the transport caused was the 2 timeouts on one node in run 1. SSH's banner exchange
timed out because every guest command opened two new connections through the seed node. The
fix is in this version: one multiplexed connection per node, and a lost connection now fails the
node (keeping its old data) instead of being recorded as one guest's error.

### Measured: the push runner gives the same data

The node runner (`tools/build_node_runner.py` -> one 12 KB file) was run once on a cluster node (40 guests) with the
node's own Python 3.13 and nothing installed: 29 s, 40 guests, 0 errors, 29 lines of at most
32,735 bytes. Rebuilt from those lines, the run was **identical** to an SSH scan of the same node
taken minutes later: same Proxmox VE version, same 1,036 node packages, and all 40 guests with
the same status, kind and package set (12 collected, 4,566 packages). The files were removed from
the node afterwards.

### Researched and lab-tested: the push path

- **It works, once three silent failures are fixed.** In a Wazuh 5.0.0-rc2 lab (`poc/wazuh-push/`),
  a 6.2 MB run (235 lines of 32 KB) arrived complete, in order and byte-identical, about 35 s
  after it was written. That needed three things that fail silently with defaults:
  - an indexer admin creating the data stream first (the manager can't, and drops every line),
  - a 4 MB agent batch size plus a full agent restart (by default 66 of 235 lines were dropped),
  - lines under 65,279 bytes (longer ones are dropped, not truncated).
- **It loses data without saying so.** A hard kill of the agent, or stopping it while the manager
  was unreachable, lost whole runs. The only traces were lines in agent or manager logs. The
  run manifest (`records.assemble()`) is what makes this safe: an incomplete run is never used.
- **Its retention isn't ours.** The events stream follows Wazuh's `stream-events-policy` (roll over
  at 20 GB, delete one hour after rollover), so pve-sbom can't rely on old runs staying around.
- **It can't say when or whether a node was read.** pve-sbom sees only what has arrived, so
  "complete" has to be designed into the data: run start/end records, line numbers, chunk
  counts, and a maximum age. A node whose run is late looks the same as a broken one until the
  age limit passes.
- **It adds a hard dependency on Wazuh.** On the day this was measured, the cluster's Wazuh
  manager had been down for three days (out of memory), so with the push scanner every node
  would have counted as failed. SSH was unaffected.
- **It doesn't remove root on the node.** The runner still runs `pct exec`/`qm guest exec` as
  root, now on every node. What goes away is the inbound key.

### What SSH costs, and how to reduce it

The real cost of SSH is a root key that can reach every hypervisor. Reduce it without changing
method:
- **Dedicated key.** Use a key for pve-sbom only, restricted with `from="<pve-sbom host>"` in
  `authorized_keys`.
- **Forced command.** Restrict the key with `command="/usr/local/sbin/pve-sbom-ssh-gate",restrict`.
  The gate is a small script that allows only the commands pve-sbom sends (`pveversion`,
  `pvesh get /cluster/status`, `qm list`, `pct list`, and the collection script through
  `pct exec`/`qm guest exec`) and refuses everything else, using `SSH_ORIGINAL_COMMAND`. Not
  built yet; it is the natural next step if the key's reach is the concern.

## Consequences

- No setup on the nodes for the default. Nodes need root SSH, and the cluster shares
  `authorized_keys`, so one key install covers a cluster.
- The push method stays a first-class option: same data, its own scanner module
  (`pve_wazuh/agent_scanner/`), its node runner (`pve_sbom/scanners/push/`), and setup in
  [`deploy/wazuh/`](../../deploy/wazuh/README.md). It is tested in unit tests and the lab, not yet
  end to end on a production cluster.
- Adding another transport later (for example the node runner writing straight to OpenSearch, with
  no Wazuh in between) means a new scanner that reads runs back with
  `pve_sbom.scanners.push.records.assemble()`. Nothing else changes.

## Revisit when

- policy or network rules forbid inbound SSH to the hypervisors: switch to `wazuh-agent`, or
  to a direct-to-OpenSearch push scanner if Wazuh's availability is the problem;
- Wazuh adds an on-demand command channel that returns output (for example a run-command task
  with a result);
- the cluster's Wazuh becomes a monitored, highly available service, which removes the main
  practical objection to the push path.
