# Setting up the `wazuh-agent` scanner

With `proxmox.scanner: wazuh-agent`, pve-sbom doesn't connect to the nodes. Each node scans itself
on a timer, and its Wazuh agent ships the result to the indexer, where pve-sbom reads it.

This is the optional method. Read [the decision record](../../docs/decisions/0001-ssh-default-scanner.md)
first: SSH stays the default, and this method only pays off when inbound SSH to the hypervisors
isn't allowed.

> **Status.** The pieces were tested separately, not end to end on a real cluster:
> - delivery through a Wazuh 5.0.0-rc2 lab (`poc/wazuh-push/`): a 6.2 MB run arrived complete,
>   in order and byte-identical, about 35 s after it was written;
> - the node runner on a real Proxmox node: identical to an SSH scan of the same node;
> - the reader against a fake indexer, in the unit tests.
>
> Wazuh 5.0 is not released yet (newest: v5.0.0-rc2), and these files follow rc2. Test on one
> node before rolling out, and keep the [lab results](../../docs/wazuh5-agent-collection.md#lab-results-500-rc2) at hand.

> **What can still go wrong, and how pve-sbom copes.** In the lab, a hard kill of the agent, or
> stopping it while the manager was unreachable, lost whole runs. A line over 65,279 bytes is
> dropped, not truncated (pve-sbom writes at most 32 KB). Nothing reports these losses. pve-sbom
> only uses a run when every line arrived; otherwise it falls back to the previous run, and once
> no complete run is newer than `max_age_hours` the node shows as failed.

## How it works

```
Proxmox node (root)                                    Wazuh manager                Indexer
pve-sbom-node.timer ─▶ pve-sbom-node.pyz ─appends─▶ /var/lib/pve-sbom/push/inventory.ndjson
                                 wazuh-agent logcollector ──▶ engine: custom decoder + output ──▶ wazuh-events-v5-pvesbom
pve-sbom (proxmox.scanner: wazuh-agent) ◀──────── newest complete run per agent ───────────────┘
```

- The node runner does exactly what the ssh scanner does on a node (`pve_sbom.scanners.collect`),
  with the commands run locally. It writes one run as lines of at most 32 KB, because the agent
  caps an event at 64 KB.
- The decoder recognises the lines by their `{"pve_sbom":1,` prefix. It copies `run_id` to
  `trace.id`, the record type to `event.action`, the line position to `event.sequence` and the
  target to `span.id`, and keeps the line in `event.original`.
- pve-sbom takes the newest `run_end` per agent and fetches that run. It uses the run only if every
  line and package chunk arrived; otherwise it falls back to the previous run. A node with no
  complete run newer than `wazuh.agent_scan.max_age_hours` counts as failed, and its old data is
  kept.

## 1. Every Proxmox node

The nodes need a Wazuh 5 agent enrolled in the group that pve-sbom reads (`wazuh.agent_group`).
Then install the runner and its timer. These are the only files added to a node:

```bash
python3 tools/build_node_runner.py            # -> dist/pve-sbom-node.pyz (standard library only)
for n in pve1 pve2 ...; do
  ssh root@$n install -d -m 0755 /usr/local/lib/pve-sbom
  scp dist/pve-sbom-node.pyz root@$n:/usr/local/lib/pve-sbom/
  scp deploy/node/pve-sbom-node.service deploy/node/pve-sbom-node.timer root@$n:/etc/systemd/system/
  ssh root@$n 'systemctl daemon-reload && systemctl enable --now pve-sbom-node.timer'
done
```

Check one run by hand: `python3 /usr/local/lib/pve-sbom/pve-sbom-node.pyz --output - | head -c 600`.

## 2. Agent group configuration

Push [`agent.conf`](agent.conf) to the nodes' agent group. It makes logcollector read the run
file and raises the agent's batch size. It only reads a file, so **remote commands stay disabled
on the agents**.

**Then restart the agent on every node** (`systemctl restart wazuh-agent`). A configuration
reload does not apply the new batch size. With the default size, the lab agent silently dropped
66 of 235 lines of a 6.2 MB run; the only trace is `Agent buffer is full: Events may be lost.` in
the agent log.

## 3. Manager: the output

Copy [`pvesbom-output.yml`](pvesbom-output.yml) to `/etc/wazuh-manager/outputs/custom/` on
every manager node (owner `wazuh-manager`, mode 0640, directory 0750). It routes the records
to `wazuh-events-v5-pvesbom` and everything else in the custom space as the default output does.
Once `outputs/custom/` exists, the custom space loads only the outputs in it.

## 4. Indexer: data stream and content

```bash
export INDEXER_URL=https://wazuh-indexer:9200 INDEXER_USER=admin INDEXER_PASSWORD=... INDEXER_CA=root-ca.pem
deploy/wazuh/indexer.sh stream     # the data stream the manager can't create itself
deploy/wazuh/indexer.sh content    # integration + decoder, promoted to the custom space
```

If the standard policy indexes unclassified events, also add
[`standard-prefilter.json`](standard-prefilter.json). Otherwise the records are indexed a second
time as unclassified.

## 5. pve-sbom

Give its OpenSearch user [`../opensearch-role-wazuh.json`](../opensearch-role-wazuh.json), then:

```yaml
proxmox:
  scanner: wazuh-agent
wazuh:
  enabled: true
  agent_group: proxmox
  agent_scan:
    index: wazuh-events-v5-pvesbom   # default
    max_age_hours: 26                # older than this = the node failed; default 26 (12 h timer x 2 + slack)
```

Check it with `pve-sbom run --stage inventory --dry-run`. Nodes whose run hasn't arrived show up
as failures, with the reason.
