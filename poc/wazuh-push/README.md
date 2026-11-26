# PoC: pve-sbom push through the Wazuh 5.0.0-rc2 agent

A local lab that tests the design in [`docs/wazuh5-agent-collection.md`](../../docs/wazuh5-agent-collection.md)
("How-to: scheduled push through the Wazuh 5 agent"). The results are in that doc, section
"Lab results (5.0.0-rc2)".

Everything runs under rootless podman on one machine. Nothing connects to a real host.

> The record format tested here uses `"vmid"` on `guest` and `pkgs` records. The production format
> (`"target"`: `"host"` or a vmid) was not tested here. Change the `span.id` mapping in
> `content/decoder.yml` from `$_pv.vmid` to `$_pv.target` when you switch.

## What is in here

| Path | What it is |
|---|---|
| `lab/env.sh` | Shared settings: pinned image digests, ports, paths, `idx`/`api` curl helpers. Source it from bash. |
| `lab/up.sh` | Brings up indexer + manager + one agent (`pve1`), creates group `proxmox`, pushes `agent/agent.conf`. Re-runnable. |
| `lab/down.sh` | Removes every lab container, volume, network and secret. `--purge` also deletes `.state/`. |
| `lab/push-agent-conf.sh` | Creates group `proxmox` and pushes `agent/agent.conf` through the Server API. |
| `lab/q.sh` | Runs a command with the lab env loaded, e.g. `lab/q.sh idx GET /_cat/indices`. |
| `lab/standard-unclassified.sh` | Turns `index_unclassified_events` on/off for the **standard** policy (duplication test). |
| `lab/count-run.sh` | Counts one run's docs per backing index by scanning `_source` (finds duplicates). |
| `agent/agent.conf` | Group config: the `<localfile>` (json) and `<agent><batch><size>4MB`. No `remote_commands`. |
| `content/integration.json` | Custom-space integration `pve-sbom` (category `other`). |
| `content/decoder.yml` | Custom-space root decoder `decoder/pve-sbom/0`. |
| `content/pvesbom-output.yml` | Manager output file for `outputs/custom/`: routes pve-sbom to `wazuh-events-v5-pvesbom`. |
| `content/create-stream.sh` | Creates template + data stream `wazuh-events-v5-pvesbom` (clone of the stock `-other` template). |
| `content/publish.sh` | Installs the output, creates integration + decoder, sets the draft policy, promotes draft → test → custom. |
| `content/standard-prefilter.json` | Optional standard-space pre-filter that keeps pve-sbom lines out of the standard policy. |
| `gen_run.py` | Simulated Proxmox node: writes one NDJSON run (from `tests/fixtures/collect_*.txt`) in one append. |
| `verify_run.py` | The pve-sbom read path: latest run per agent, completeness check, reassembly with `parse_inventory`. |

`.state/` (git-ignored) holds certificates, passwords, the agent's NDJSON directory and the run files.

## Versions

- Images, pinned by digest in `lab/env.sh`: `wazuh/wazuh-indexer`, `wazuh/wazuh-manager`,
  `wazuh/wazuh-agent`, all tag `5.0.0-rc2` (the agent reports `version 5.0.0, stage rc2`).
- `wazuh/wazuh-docker` at tag `v5.0.0-rc2` (cert and credential helpers), cloned into `.state/`.
- Certificate tool: `wazuh-certs-tool-5.0.0-rc2.sh` from
  `packages-staging.xdrsiem.wazuh.info/pre-release/5.x/installation-assistant/`.

## Requirements

podman (tested with 5.4.2, rootless), python3, curl, git, openssl. About 4 GB RAM and 3 GB of
images. No `aardvark-dns` needed: the lab network has DNS off and fixed addresses
(`10.89.77.10` indexer, `.11` manager, `.12` agent, override with `SUBNET`).

Ports, both bound to 127.0.0.1 only: `INDEXER_PORT` (default 19200) and `API_PORT` (default 15500).
Export different values before every command if those are taken, for example
`export INDEXER_PORT=19300 API_PORT=15550`.

## Steps

Run from this directory, with bash.

```bash
# 1. Lab: certs, passwords, indexer, manager, agent pve1 in group proxmox (3-5 minutes).
bash lab/up.sh

# 2. The data stream must exist before the first event (the manager cannot create it).
bash content/create-stream.sh

# 3. Custom-space content. CMSync loads it within analysisd.cm_sync_interval (120 s).
bash content/publish.sh
podman exec pvesbom-lab-manager grep "space 'custom'" /var/wazuh-manager/logs/wazuh-manager.log

# 4. The agent applies a centrally pushed <batch> only after a full restart, not on the
#    automatic reload after an agent.conf change.
podman exec pvesbom-lab-agent grep -c 4MB /var/ossec/etc/shared/agent.conf   # wait until 1
podman exec pvesbom-lab-agent /var/ossec/bin/wazuh-control restart

# 5. A big node: 30 guests x 3000 packages, 32 KB lines (~6.2 MB, 235 records).
python3 gen_run.py --guests 30 --pkgs 3000 --chunk-bytes 32768 --run-id big \
  --keep .state/big.ndjson --out .state/agent-data/inventory.ndjson
lab/q.sh python3 verify_run.py --run-id big --expect .state/big.ndjson --wait 300

# 6. The read path pve-sbom would use: newest run per agent, checked and reassembled.
lab/q.sh python3 verify_run.py

# 7. Tear down. Add --purge to delete .state/ as well.
bash lab/down.sh
```

Note: a new file is picked up on logcollector's next file check (`logcollector.vcheck_files`,
64 s). Appends to a file it already has open are read within about 2 s.

### Other tests from the doc

```bash
# Line-size limit: exact byte sizes, each line ends in <END> when intact.
python3 gen_run.py --run-id probe-1 --probe 65000 65278 65279 65280 70000 500 --out .state/agent-data/inventory.ndjson
lab/q.sh python3 verify_run.py --probe probe-1

# Collateral loss after an oversized line: expect n=4 missing as well as n=2.
python3 gen_run.py --run-id probe-2 --probe 500 70000 501 502 503 504 --out .state/agent-data/inventory.ndjson
lab/q.sh python3 verify_run.py --probe probe-2

# Duplication through the standard policy: turn unclassified on, write a run, count per index.
bash lab/standard-unclassified.sh true       # wait for "Successfully synchronized space 'standard'"
python3 gen_run.py --run-id dup --out .state/agent-data/inventory.ndjson
lab/count-run.sh dup                         # pvesbom AND unclassified
lab/q.sh idx POST /_plugins/_content_manager/filters -H 'Content-Type: application/json' \
  --data-binary @content/standard-prefilter.json
bash lab/standard-unclassified.sh false

# Agent restart, hard kill and disconnect.
podman exec pvesbom-lab-agent /var/ossec/bin/wazuh-control restart
podman kill -s KILL pvesbom-lab-agent && podman start pvesbom-lab-agent
podman network disconnect pvesbom-lab pvesbom-lab-agent
podman network connect --ip 10.89.77.12 pvesbom-lab pvesbom-lab-agent
```

## Gotchas found while building this

- **Rootless podman.** `bootstrap.memory_lock` must be `false`, the memlock and 655360-nofile
  ulimits of the upstream compose file are dropped, and the certificate tool runs under
  `podman unshare` because it refuses to run unless uid is 0.
- **No `aardvark-dns`.** Container names don't resolve, so the network uses fixed IPs and `--add-host`.
- **Data stream.** The custom output alone is not enough. See `content/create-stream.sh`.
- **`outputs/custom/`.** Once that directory exists, the custom space loads only the outputs in it,
  so `pvesbom-output.yml` keeps the default routing as fallback branches.
- **`event.original` is not searchable** (`index: false`, no doc values). Query on `trace.id`.
