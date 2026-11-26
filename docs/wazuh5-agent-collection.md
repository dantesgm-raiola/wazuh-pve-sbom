# Can the Wazuh 5 agent replace SSH for collection?

Status: research note, 2026-11-25, updated 2026-11-26 with [lab results](#lab-results-500-rc2)
from a local Wazuh 5.0.0-rc2 deployment (`poc/wazuh-push/`). The production version of the push
path is in `deploy/wazuh/`, `src/pve_sbom/scanners/push/` and `src/pve_wazuh/agent_scanner/`.

## Verdict

**Only partly. The agent can push data on a schedule, but it can't replace on-demand SSH collection.**
**In the lab the push path worked end to end, but only after fixing three things that fail
silently with defaults** (see [Lab results](#lab-results-500-rc2)).

- **Not possible: on-demand, request/response.** Wazuh 5 has no supported way for an external tool to
  say "run this on agent X now" and get the output or an exit status back. Active Response is
  fire-and-forget: the manager "never learns what came of it". The 4.x `PUT /active-response` API
  endpoint is gone.
- **Not possible: a custom states index.** Agents can only write to the built-in `wazuh-states-*`
  families. Those come from compiled-in modules (syscollector, FIM, SCA, agent_info) over an
  internal sync protocol. There is no plugin or SDK for adding a syscollector-like module.
- **Possible, with work: scheduled push as events.** A root script on each node runs the existing
  collection. The agent ships its output line by line (logcollector, `json` format) into a
  `wazuh-events-v5-*` data stream. pve-sbom then reads that stream. This needs a custom decoder
  and output in the Wazuh engine, a chunked output format (each event is capped at 64 KB), and a
  run manifest so pve-sbom can tell a complete run from a partial one.
  - [L] Proven on 5.0.0-rc2: a 6.2 MB run (235 lines of 32 KB) arrived complete, in order and
    byte-identical, searchable about 35 s after the write.
  - [L] It is lossy without the manifest. With default settings the agent dropped 66 of 235 lines.
    A SIGKILL or a stop during a manager outage lost whole runs. A line over 65,279 bytes is
    dropped and can take the next good line with it. In every case the only trace was a line in
    an agent or manager log. The manifest check caught all of these.
  - [L] On a real Proxmox node (a cluster node with 40 guests), the production node runner wrote 29 lines
    (longest 32,735 bytes) in 29 s. Its reassembled run was identical to an SSH scan of the same
    node. That test covered the node side only, not delivery through an agent.

**Recommendation.** Keep SSH as the default collector. Build the Wazuh push path only if removing
inbound root SSH to the hypervisors is a hard requirement. If you do build it, use the design in
[How-to](#how-to-scheduled-push-through-the-wazuh-5-agent). Before investing, consider the simpler
alternative in [Alternatives](#alternatives): the same node-side script posting straight to
OpenSearch.

**Release status caveat.** Re-checked 2026-11-26: there is still **no `v5.0.0` tag or release** in
`wazuh/wazuh`. The newest is `v5.0.0-rc2` (2026-10-30, marked prerelease), and documentation.wazuh.com
serves 5.0 as `5.0-rc`. The Proxmox nodes in our test cluster run the `wazuh-agent` package `5.0.0-1`.
That is **not evidence of GA**: pre-release builds carry the plain version too. The rc2 agent image
used in the lab reports `"version": "5.0.0", "stage": "rc2"` in `/var/ossec/VERSION.json`. Check
`stage` in that file on a node to know which build it runs. Everything below was checked against
`v5.0.0-rc2` and can still change before GA. [S1][S2]

How to read the markers: **[V]** = verified against the source cited. **[I]** = inferred, not
confirmed in a 5.x source. **[L]** = observed in the lab (Wazuh 5.0.0-rc2 containers, see
[Lab results](#lab-results-500-rc2)), or on a real node where stated. Source IDs (S1, S2, ...) are
listed at the end.

---

## 1. Mechanisms in the Wazuh 5 agent

| Mechanism | Trigger | Output path | Size limit | Privileges | 5.x status | Source |
|---|---|---|---|---|---|---|
| **Active Response** | An Indexer Alerting monitor matches an indexed event. Its Active Response notification channel writes a doc to the `wazuh-active-responses` data stream. clusterd turns it into an `active_response` task. The agent picks the task up on its next `POST /control`. | **None.** The script's stdout is used only for the `check_keys` handshake. The task is marked `delivered` when it is handed out, with no ack after it runs. The script can only write its own `active-responses.log`. | n/a | root (execd keeps uid 0). Runs only executables already present in `active-response/bin/`. | Reworked in 5.0. No `<active-response>` or `<command>` in the manager config, and no API endpoint. | [V] S3 S4 S5 S6 S7 S8 |
| **Command wodle** (`<wodle name="command">`) | Schedule on the agent (`interval`, `time`, `day`, `wday`, `run_on_start`) | One JSON event per run (`process.io.text`, `process.exit_code`). Goes to `POST /stateless`, then the engine, then `wazuh-events-v5-<category>`. It is indexed only if a decoder classifies it, or if indexing of unclassified events is turned on. | **64 KB per event.** Longer output is truncated, and if the event still doesn't fit, only metadata is sent. | root on Linux | Present. Centrally pushed blocks need `wazuh_command.remote_commands=1` on the agent. | [V] S9 S10 S11 S12 S15 S16 S22 |
| **Logcollector `command` / `full_command`** | `frequency` on the agent | `command`: one event per line. `full_command`: one event for the whole output. Same path as above. | 64 KB per event (`OS_MAXSTR`) | root on Linux | Present. Centrally pushed blocks need `logcollector.remote_commands=1`. | [V] S11 S12 S13 |
| **Logcollector file (`json`, `syslog`, ...)** | Lines appended to a file | One event per line. Same path as above. | 64 KB per line; [L] exactly 65,279 bytes, longer lines dropped | n/a (reads a file) | Present. Can be pushed centrally **without** `remote_commands`, because only command entries are gated. | [V] S13 S14 |
| **Stateful inventory sync** (syscollector, FIM, SCA, agent_info) | Built-in module cycles | `POST /stateful` to the Inventory Sync Server, which writes `wazuh-states-*` transactionally. A `200` means flushed to the indexer. | 1 MiB per delta session by default. Larger first syncs are allowed. | root | New in 5.0. Internal only: no public extension point. | [V] S17 S18 S19 S20 S24 |
| **SCA command checks** | SCA policy scan | Pass/fail per check into `wazuh-states-sca`. No command output. | n/a | root | Present. Remote policies need `sca.remote_commands=1`. | [V] S12 |
| **Server API task endpoints** | `PUT /agents/{id}/restart`, `/reload`, `/upgrade`, `PUT /agents/scan/vulnerability` | Restart, reload, upgrade, and a vulnerability rescan. No "run command" task. | n/a | n/a | The agent accepts only 4 task types: `active_response`, `agent_restart`, `agent_reload`, `remote_upgrade`. | [V] S5 S7 S8 |
| **Separate `wazuh/wazuh-agent` repo** (new C++ agent) | — | — | — | — | Its README says "Work in progress ... not functional and is not compatible with the official release". It is not the 5.0 agent. | [V] S26 |

The agent runs as root on Linux. On agent builds, `wazuh-modulesd`, `wazuh-logcollector` and
`wazuh-execd` change only their group and keep uid 0. Only `wazuh-agentd` drops to the `wazuh`
user [V] S16. The 5.0-rc docs state it directly: monitored commands run with the agent's
privileges, which are "the `root` user on Linux and macOS" [V] S15.

### What changed from the 4.x assumptions

| 4.x assumption | 5.x finding |
|---|---|
| Active Response runs a script and returns no output | **Still true, and stricter.** It is triggered only by Indexer Alerting through the `wazuh-active-responses` stream. There is no `PUT /active-response` in the 5.0 API spec, and only binaries already in `active-response/bin/` can run. [V] S3 S4 S8 |
| Command monitoring returns output as events | **True.** It goes into the new engine and `wazuh-events-v5-*` data streams, not `wazuh-alerts-*`. Unclassified events are not indexed by default. [V] S9 S22 |
| Centrally pushed commands need `remote_commands=1` | **True.** Defaults are `logcollector.remote_commands=0`, `wazuh_command.remote_commands=0` and `sca.remote_commands=0` in `etc/internal_options.conf`. [V] S12 S13 |
| About 64 KB per event | **True for stateless events.** `OS_MAXSTR` is 65536, and the stateless queue is still the 64 KB DGRAM queue. Only the stateful sync path bypasses it. [V] S10 S11 S20 |
| Output flows through analysis rules into alerts | **Changed.** analysisd is replaced by the engine (`wazuh-manager-analysisd`). The engine decodes events, then outputs route them to `wazuh-events-v5-<category>` or `wazuh-findings-v5-*`. Filebeat is gone. [V] S1 S22 |

---

## 2. The five questions

### Q1. How can the agent run a command or script?

- **On demand from the server or API: not supported.** The only server-to-agent channel is the
  Task Manager, and the agent handles just four task types (S5). Active Response is the only one
  that executes something. It starts from an Indexer Alerting monitor, not from an API call. The
  manager-side poller only accepts response documents that point at a `wazuh-events-v5-*` or
  `wazuh-findings-v5-*` document (S4). It is fire-and-forget (S4, S7).
  - [I] You could in principle fake a trigger by writing an event and a response document into the
    indexer. That is unsupported, needs indexer write access to Wazuh's internal streams, and still
    returns no result.
- **On a schedule from config: supported.** Use the command wodle or a logcollector command, either
  in local `ossec.conf` or pushed through a group's `agent.conf`. Pushed commands are ignored unless
  `remote_commands=1` is set on the agent (S9, S12, S13).
- **Custom modules or plugins: none.** The sync-protocol docs describe it as infrastructure "for
  internal Wazuh modules (FIM, SCA, Inventory)", linked only into agent build targets (S19). Adding
  a module means patching and rebuilding the agent.

**Where output lands.** Command and logcollector output becomes a stateless event. The path is
`POST /stateless` to remoted, then the engine, then a data stream `wazuh-events-v5-<category>`.
The category comes from the decoder that matched. Unmatched events go to
`wazuh-events-v5-unclassified`, but only when the policy enables unclassified indexing (S22, S24).

**Index mapping limits.** The events template (`wazuh-events-v5*`) is `dynamic:
strict_allow_templates` and follows the Wazuh Common Schema (S21). Relevant fields:

- `process.io.text` is a `keyword` with `ignore_above: 4096`. Longer values are kept in `_source`
  but not indexed.
- `event.original` is a stored, unindexed `keyword`.
- `package.name` and `package.version` exist. There is **no** field for the source package.

Engine decoders may write only schema fields or temporary `_` fields (S22). [L] So the payload
travels in `event.original`, which is kept in `_source` but **cannot be queried at all** (a query on
it fails with "not indexed, and does not have doc_values"). The few keys pve-sbom has to filter on
are copied by the decoder into existing keyword fields: `run_id` → `trace.id`, record type →
`event.action`, line number → `event.sequence` (long), guest → `span.id`. No custom mapping is
needed for that.

### Q2. Can custom inventory go into a states index?

**No supported way.**

- The Inventory Sync Server accepts documents only for indices that pass
  `isAgentScopedStateIndex()`: `wazuh-states-inventory-*`, `wazuh-states-vulnerabilities` (clean
  only), `wazuh-states-fim-*`, `wazuh-states-sca` and `wazuh-states-sca-*` (S18). Documents for
  other indices are skipped with a warning (S17).
- The data must arrive as a FlatBuffers `FullSession` through the agent's local `queue-sync` Unix
  socket (S20). Only the compiled-in modules produce these sessions.
- [I] A root process on the node could in theory hand-craft a session for something like
  `wazuh-states-inventory-guestpackages`. It would pass the prefix allowlist, but no index template
  exists for it (S21), and it would break the module's checksum and resync logic. Treat this as not
  viable.
- Syscollector has no option to look inside containers or VMs. Its configuration lists only the
  host's own 13 inventory tables (`docs/ref/modules/syscollector/configuration.md`) [V].

### Q3. Security model

- **Pushing commands from the manager.** `remote_commands=1` must be set in
  `local_internal_options.conf` on each node. Once set, anyone who can change that group's
  `agent.conf` can run arbitrary commands **as root on every hypervisor in the group**. That
  includes API users allowed to update group configuration (`PUT /groups/{id}/configuration`) and
  root on any manager node. Changes reach agents within `remoted.shared_reload` plus one poll
  interval (S12, S14). [I] This is a fleet-wide root-execution path. Do not enable it for Proxmox
  nodes.
- **Pushing file collection only.** A `<localfile>` that reads a file needs no `remote_commands`
  (S13). The script and its schedule stay under local control, for example through config
  management.
- **Active Response.** Only pre-installed `active-response/bin/*` executables run. The trigger is
  controlled by whoever can create Alerting monitors and Active Response channels in the indexer.
  The agent-side `<active-response>` block is read only from local `ossec.conf` (S3, S14).
- **Data integrity.** On the HTTPS route, remoted cross-checks the batch's `wazuh.agent.id` against
  the authenticated agent (S24). The stateful path also overlays authoritative `wazuh.agent.*`
  fields (S17). One node cannot write data as another node.
- **Comparison with today.** pve-sbom holds a root SSH key to every node, so the pve-sbom host is
  the high-value target. With the push design, nothing connects to the nodes. The trust moves to
  the Wazuh manager and indexer, which already run root-level agents on the nodes.

### Q4. Can pve-sbom trigger a collection and learn whether it succeeded?

**No.**

- There is no run-command API, no job ID, and no result channel (S7, S8).
- The closest thing is `PUT /agents/scan/vulnerability`, which triggers a vulnerability rescan
  only.
- Task status in the Task Manager stops at `delivered`. The manager "never learns what came of it"
  (S7).
- Success therefore has to be inferred from the data itself. The run manifest below does that.

### Q5. Bottom line

| Requirement of pve-sbom | Wazuh 5 agent |
|---|---|
| Run collection on demand when the `inventory` stage starts | No |
| Return MBs of output per node | Only as many events of 64 KB or less each, by schedule. [L] 6.2 MB per run worked once the agent batch was raised to 4MB. |
| Know per node and per guest whether a run succeeded | Only by designing it into the data (manifest), and only after a delay |
| Store state, not time series | No custom states index. Events are time series, kept under the stream's ISM policy. |
| `pveversion` | [I] Can be derived from the node's `pve-manager` package in `wazuh-states-inventory-packages`, which pve_wazuh already reads. It can also go into the manifest. |
| `pvesh get /cluster/status` | Not available from Wazuh. Discovery by agent group already covers node lists. Cluster names can go into the manifest. |

---

## How-to: scheduled push through the Wazuh 5 agent

Use this only if you decide to remove SSH. Steps marked [L] were run in the 5.0.0-rc2 lab; steps
marked [I] were designed from the sources and docs but not tested. The ready-to-use files are in
`deploy/wazuh/` (production) and `poc/wazuh-push/` (the lab, with exact steps in its README).

> The lab tested an earlier record format with `"vmid"` on `guest` and `pkgs` records. The
> production format uses `"target"` (`"host"` or a vmid), and its decoder maps `target` to
> `span.id`. The results below don't depend on that field.

### Flow

```
Proxmox node (root)                                     Wazuh manager                Indexer
pve-sbom-collect (timer) ──writes NDJSON──▶ inventory.ndjson
                                   logcollector <json> ──POST /stateless──▶ engine ──▶ wazuh-events-v5-pvesbom
                                                                 (custom decoder + output)        │
pve-sbom (inventory stage, pve_wazuh) ◀─────────── search by run_id ─────────────────────────────┘
```

### Step 1. The node script, deployed locally

Install `/usr/local/sbin/pve-sbom-collect` (owner root, mode 0700) with config management, not
through Wazuh. It reuses `COLLECT_SCRIPT` and the guest-exec logic that already exist in
`packages.py` and `guests.py`, but runs them locally instead of over SSH:

1. Create `run_id` = `<node>-<UTC timestamp>`.
2. Run `pveversion`, `pvesh get /cluster/status --output-format json`, `qm list` and `pct list`.
3. For each running guest, run `pct exec` or `qm guest exec` with `COLLECT_SCRIPT`, using the same
   timeouts and truncation checks as `guests.py`.
4. Write the records to a temporary file. When the run finishes, append the whole file in one go to
   `/var/lib/pve-sbom/wazuh/inventory.ndjson`, so the file only ever holds complete runs.
5. Keep each line well under 64 KB (target 32 KB or less). [L] The hard limit is **65,279 bytes**
   per line, not counting the newline. A longer line is dropped, not truncated, and can also drop
   the next good line. See [Lab results](#lab-results-500-rc2).
6. Write compact JSON with `"pve_sbom":1` as the **first key**. Python's
   `json.dumps(rec, separators=(",", ":"), ensure_ascii=False)` does this. [L] Logcollector
   re-serializes every line with cJSON. Compact output from Python round-trips byte for byte, but
   whitespace, `\/` and number formats (`1.50`, `1e3`) are rewritten. The decoder matches the
   prefix `{"pve_sbom":1,`, so a record with another first key is silently ignored.
7. Give every record its 1-based position in the run (`"n"`), so the reader can spot gaps and
   duplicates.

Record types, one JSON object per line. The `"pve_sbom": 1` key lets the decoder match them.

```json
{"pve_sbom":1,"type":"run_start","run_id":"pve1-20261125T020000Z","node":"pve1","cluster":"lab","pveversion":"pve-manager/9.1.1/...","guests":[{"vmid":"101","kind":"lxc_ct","name":"web","status":"running"}]}
{"pve_sbom":1,"type":"guest","run_id":"...","vmid":"101","kind":"lxc_ct","os_release":"ID=debian\nVERSION_ID=13\n...","manager":"dpkg","chunks":3,"error":null}
{"pve_sbom":1,"type":"pkgs","run_id":"...","vmid":"101","seq":1,"of":3,"lines":"installed\tlibssl3t64\t3.5.1-1\topenssl\n..."}
{"pve_sbom":1,"type":"run_end","run_id":"...","records":57,"guest_errors":1,"ok":true}
```

- `lines` holds the raw `COLLECT_SCRIPT` package lines, so the parsers in `packages.py` work
  unchanged.
- The `guests` list in `run_start` covers every guest, including stopped ones, so the prune logic
  in `prune_missing_guests` keeps working.

Scheduling: a systemd timer, or a **local** `<wodle name="command">` with
`<ignore_output>yes</ignore_output>` in the node's own `ossec.conf`. A local wodle needs no
`remote_commands` (S9, S10). Don't put the command in `agent.conf`.

### Step 2. Agent configuration (central is fine)

In the Proxmox group's `agent.conf`, which can be pushed without `remote_commands` (S13, S14):

```xml
<agent_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/lib/pve-sbom/wazuh/inventory.ndjson</location>
    <only-future-events>no</only-future-events>
  </localfile>
  <agent>
    <batch>
      <size>4MB</size>
      <interval>10s</interval>
    </batch>
  </agent>
</agent_config>
```

- [L] Pushed through the Server API (`PUT /groups/proxmox/configuration`) with
  `remote_commands` left at 0. The agent picked it up about 60 s after joining the group.
- [L] **The batch size is required.** The agent drops events, newest first, once its in-memory
  accumulator holds more than 4 × `<batch><size>` (4 MB by default). Logcollector reads a whole run
  in one pass, so the default lost 66 of 235 lines of a 6.2 MB run. The only trace is
  `Agent buffer is full: Events may be lost.` in the agent log. 4MB gives a 16 MB cap. Keep it at
  or below the manager's `remoted.auth_max_body_size` (5 MiB). The ×4 multiplier itself can't be
  configured in rc2.
- [L] **A pushed `<batch>` takes effect only after a full agent restart**
  (`wazuh-control restart` or `systemctl restart wazuh-agent`). The automatic reload that follows
  an `agent.conf` change kept the old size: the agent's config report still showed `1048576`, and
  the next run lost the same 66 lines. Restart each node's agent once after rolling this out.
  `deploy/wazuh/README.md` does not say this yet.
- [L] Rotation: renaming the file and starting a new one worked. The new file was found and read
  from the start (`Runtime-discovered files will be read from beginning`), and its run arrived
  complete 23 s after the write. Appending every run to one file also works (see Lab results).

### Step 3. Server configuration

All [L]. Scripts: `deploy/wazuh/indexer.sh stream|content` (production) or
`poc/wazuh-push/content/` (lab). Do them in this order:

1. **Output file on every manager node.** Copy the output to
   `/etc/wazuh-manager/outputs/custom/` (owner `wazuh-manager`, 0640, directory 0750). Outputs
   are manager files, not indexer content. Once `outputs/custom/` exists, the custom space loads
   *only* the outputs in it. So the file routes `event.module == pve-sbom` to
   `wazuh-events-v5-pvesbom` and keeps the two default branches (unclassified, then
   `wazuh-events-v5-${wazuh.integration.category}`) for anything else.
2. **Create the data stream as an indexer admin, before the first event.** The manager writes as
   the indexer user `wazuh-manager`, whose role has only `read` and `index` on `wazuh-events-v5-*`.
   rc2 ships templates only for the eight category streams. Without this step every record fails
   with `security_exception: no permissions for [indices:admin/create]` and is dropped. In the lab
   a whole run was lost that way, with only a WARNING in the manager log. The fix is to clone the
   stock `wazuh-events-v5-other-template` under the pattern `wazuh-events-v5-pvesbom*` at a higher
   priority, keeping its mappings, settings and ISM policy, then `PUT _data_stream/wazuh-events-v5-pvesbom`.
   Re-run this after Wazuh upgrades. *Alternative:* keep only the default output, and the records
   go to `wazuh-events-v5-other` (the integration's category) with no template step. pve-sbom then
   filters on `event.module`. [I] This variant was not run.
3. **Integration and decoder in the draft space** (Content Manager API on the indexer):
   `POST /_plugins/_content_manager/integrations` (title `pve-sbom`, category `other`), then
   `POST /_plugins/_content_manager/decoders` with `{"integration": <id>, "resource": <decoder>}`.
   The decoder:
   ```yaml
   name: decoder/pve-sbom/0
   check:
     - event.original: "starts_with('{\"pve_sbom\":1,')"
   normalize:
     - map:
         - _pv: parse_json($event.original)
         - event.module: pve-sbom
         - event.dataset: pve_sbom.inventory
         - event.kind: state
     - map:
         - trace.id: $_pv.run_id
         - event.action: $_pv.type
         - event.sequence: $_pv.n
     - check:
         - _pv.vmid: exists()      # production: _pv.target
       map:
         - span.id: $_pv.vmid      # production: $_pv.target
   ```
4. **Draft policy.** `PUT /_plugins/_content_manager/policy/draft` with `root_decoder` = the
   decoder id, `integrations` = [the integration id], `index_unclassified_events: false`. The
   custom space starts empty, with no root decoder, so this decoder is the root of its own tree.
   Events it doesn't match are not indexed by the custom space.
5. **Promote twice.** `GET /_plugins/_content_manager/promote?space=draft`, then
   `POST /_plugins/_content_manager/promote` with that change list. Repeat with `space=test`.
   Both promotions passed engine validation on the first try. The manager's CMSync loaded the custom
   space within one `analysisd.cm_sync_interval` (120 s): `Successfully synchronized space 'custom'`.
6. **Duplicates through the standard policy.** Every event also goes through the standard policy,
   where these lines are `unclassified`. With the default `index_unclassified_events: false` they
   are dropped there, and nothing is duplicated. If someone turns that flag on, every record is
   indexed a second time in `wazuh-events-v5-unclassified`. A standard-space pre-filter prevents
   that: `POST /_plugins/_content_manager/filters` with `space: standard`, `type: pre-filter`,
   `check: NOT starts_with($event.original, '{"pve_sbom":1,')`.
7. **Retention.** The new stream gets ISM policy `stream-events-policy` automatically. It rolls a
   backing index over at 20 GB per primary shard or 200 M documents, and deletes it 1 h after it
   was rolled over. At about 6 MB per node and run, a dedicated stream rolls over after
   thousands of runs, and the newest backing index is never deleted. So the latest run stays
   readable. Old runs pile up until a rollover; if that matters, give the stream its own ISM policy
   (for example rollover at 7 days, delete 1 day later).

### Step 4. How pve-sbom reads it and detects success

For each agent in the Wazuh group (the existing `discovery.agents_in_group`):

1. Find the newest `run_end` for `wazuh.agent.id` that pve-sbom has not processed yet. [L] One query
   covers all agents:
   ```json
   {"size": 0, "query": {"term": {"event.action": "run_end"}},
    "aggs": {"agents": {"terms": {"field": "wazuh.agent.id", "size": 10000},
      "aggs": {"last": {"top_hits": {"size": 1, "sort": [{"@timestamp": "desc"}],
                                     "_source": ["trace.id", "wazuh.agent"]}}}}}}
   ```
2. Fetch all records with that `run_id` **and that agent id**:
   `bool.filter: [{term: {trace.id: <run_id>}}, {term: {wazuh.agent.id: <id>}}]`, sorted by
   `event.sequence`, paged with `search_after`. Take `_source.event.original`. [L] The agent id
   and name come from the manager (`wazuh.agent.id`, `wazuh.agent.name`, `wazuh.agent.groups`), not
   from the line, so filtering on them stops one node from passing off a run as another's. The
   run is **complete** only if all of these hold:
   - `run_start` and `run_end` are both present;
   - the number of distinct `n` equals `run_end.records`;
   - every guest has all `seq` 1..`of` chunks.

   [L] `poc/wazuh-push/verify_run.py` does exactly this. It reassembles each guest and parses it
   with the unchanged `packages.parse_inventory()`.
   Otherwise treat it as a node failure, and **don't prune**. This matches what `guests.run` does
   today on an SSH error.
3. A guest with an `error` becomes a `collect_error` machine doc, as today.
4. **Staleness.** If the newest complete run is older than a configured `max_age` (for example 2× the
   timer interval), record the node as failed in `pve-sbom-status`. [I] To tell "agent
   disconnected" apart from "script broken", check the agent's status with the Server API
   (`GET /agents`).

Failure detection is after the fact. pve-sbom learns of a failure only when the expected run
doesn't show up.

### Step 5. Changes in `pve_wazuh` and `pve_sbom` (described, not implemented)

- **`pve_sbom.extensions`.** The guests collector is not pluggable today: `Extension` has only
  `node_sources` and `host_package_sources`. Add a `guest_package_sources` hook that mirrors
  `host_package_sources`, selected by a new `proxmox.guest_packages: ssh | wazuh`. This keeps
  `pve_sbom` free of Wazuh code, as `tests/test_boundaries.py` requires.
- **`pve_wazuh/guests.py` (new collector `wazuh_guests`).**
  - Implement the read-and-verify logic from Step 4.
  - Turn records into `Inventory` with `packages.parse_inventory()`, after joining `os_release`,
    the marker, `manager` and the chunk `lines`.
  - Write docs with the existing `machines.identity`, `package_docs`, `machine_doc`,
    `prune_assets` and `prune_missing_guests`, using `guest_asset_id` semantics
    (`proxmox-guest:<cluster>:<vmid>`).
  - Report status as `wazuh_guests`.
- **Platform.** Take `pveversion` from `run_start`, or from the `pve-manager` package that
  `wazuh_mirror` already reads, so the `platform` collector doesn't need SSH either.
- **Config.** Add `wazuh.events_index` (default `wazuh-events-v5-pvesbom`) and `wazuh.max_run_age`.
- **OpenSearch role.** Add read on `wazuh-events-v5-pvesbom*` to `deploy/opensearch-role-wazuh.json`.
- **Ship the node script.** Add it as `deploy/node/pve-sbom-collect`, generated from
  `COLLECT_SCRIPT` so the two can't drift apart.
- **Docs.** In the README, cluster discovery (`pvesh`) does not apply in this mode. Nodes come only
  from the Wazuh agent group.

### Trade-offs

| | SSH (today) | Wazuh push |
|---|---|---|
| Inbound access to hypervisors | root SSH key on the pve-sbom host | none |
| Freshness | when the stage runs | as old as the last timer run |
| Success signal | immediate, per guest | inferred from the manifest, delayed |
| Moving parts | ssh | node script + timer, localfile + agent batch size (and one agent restart), engine integration + decoder + policy, output file on every manager node, data stream + template, ISM retention |
| Silent loss modes | none (SSH errors are immediate) | [L] five, all caught by the manifest (see [Lab results](#lab-results-500-rc2)) |
| Who can run code on the hypervisor | holder of the SSH key | config management (script). Also Wazuh group admins **only if** `remote_commands=1` (don't enable). |
| Depends on Wazuh 5 internals | no | yes: engine content format, `wazuh-events-v5` templates. Still RC as of today. |

---

## Lab results (5.0.0-rc2)

**Setup.** Run on 2026-11-25 and 26 with rootless podman. Images `wazuh/wazuh-indexer`, `wazuh-manager` and
`wazuh-agent` tag `5.0.0-rc2`, pinned by digest. One indexer, one manager, one agent (`pve1`, id
`001`) in group `proxmox`. The agent tailed a file written by `poc/wazuh-push/gen_run.py`, which
builds runs from `tests/fixtures/collect_*.txt` in the `vmid` format. Each run was checked with
`poc/wazuh-push/verify_run.py`. Reproduce with `poc/wazuh-push/README.md`. Everything in this
section is [L] unless marked otherwise.

### Answers

| # | Question | Result |
|---|---|---|
| 1 | Author and publish a custom decoder and output | Works: output file in `outputs/custom/`, data stream created by an admin, integration and decoder via the Content Manager API, draft policy root decoder, promote draft → test → custom. Details in [Step 3](#step-3-server-configuration). Two steps are easy to miss and fail silently: the data stream (else `indices:admin/create` is denied and events are dropped), and the output-before-sync order. |
| 2 | `event.original` kept byte for byte? | Yes, in `_source.event.original`, for every line up to 65,279 bytes. Compared byte for byte on 1,155 records in 9 runs, mostly 32 KB lines. It is re-serialized by logcollector's cJSON, so only compact JSON survives unchanged (`\/`, spaces and number formats get rewritten). It cannot be queried. |
| 3 | Indexed twice by the standard policy? | Not with defaults: the standard policy treats the lines as `unclassified` and `index_unclassified_events` is `false`. With that flag on, every line was indexed twice (`dup-1`: 8 in `-pvesbom`, 8 in `-unclassified`). A standard-space pre-filter stopped it (`dup-2`: 8 in `-pvesbom` only). |
| 4 | Largest intact line | **65,279 bytes** (newline not counted). That line arrives, with an `ERROR: Large message size` in the agent log. 65,280 bytes and over are **dropped**, not truncated or split. An oversized line can also drop the second good line after it: in `probe-2` (500, 70000, 501, 502, 503, 504 bytes) the lines n=2 *and* n=4 were lost. Logcollector's `fgets(…, 65280)` and a flag that is never reset explain it (`read_json.c`). Keep lines ≤ 32 KB. |
| 5 | Large run (30 guests × 3000 packages = 6.2 MB, 235 lines ≤ 32,758 bytes) | Default agent: **66 of 235 lines lost** (`big-1`, `big-2`), all the 32 KB lines after about 4.16 MB. With `<batch><size>4MB` applied by a restart: **235/235, in order, byte-identical** (`big-3`). The engine stamped the last line 13 s after the write, and the run was searchable after 33.5 s. Small runs: searchable after 13–30 s (agent batch interval 10 s, engine bulk flush `analysisd.indexer_flush_interval` 20 s). No engine-side drops or throttling seen (`analysisd.event_queue_eps` 0, 32 MB queue). |
| 6a | Several runs in one file | Works: three 0.7 MB runs appended within 0.2 s, all complete. Runs appended over the whole session (about 54 MB in one file) were each read once. |
| 6b | Agent restart mid-run | Graceful `wazuh-control restart` right after the write: complete, no duplicates (`restart-2`). **`SIGKILL` 1.5 s after the write: the whole run lost** (`restart-3`, 0/235). Logcollector's bookmark had already passed the run, but the events were still in the agent's memory. |
| 6c | Agent cut off from the manager | Run written right after the disconnect (`disc-2`, 6.2 MB) and run written after the agent paused (`disc-3`): both **arrived complete about 42 s after reconnecting**. The agent logs `Manager unreachable. Pausing module event production` about 30–40 s after losing the manager, and logcollector then logs `Process locked due to agent is offline`. The buffer is in memory only: when the agent was stopped during an outage (`disc-1`), that run was lost. |
| 6d | File rotation | Renaming the file and writing a new one: the new file was read from the start, and its run arrived complete 23 s after the write (`rot-1`). In-place truncation was not tested. |
| 7 | Read path, agent id, `run_id` searchable | See [Step 4](#step-4-how-pve-sbom-reads-it-and-detects-success). Agent id and name are set by the manager in `wazuh.agent.*`. `run_id` is searchable as `trace.id` through the decoder mapping, with no template of our own. The only template is the verbatim clone that the stream needs to exist. |
| 8 | Retention | `stream-events-policy` attached automatically: rollover at 20 GB per primary shard or 200 M docs, then delete 1 h after rollover. In practice runs are kept until a rollover. |

### What each failure looks like

None of these failures produces an error the node script or pve-sbom can see. The manifest
(`run_end.records`, `n`, chunk `seq`/`of`) detected every one in the lab, so **it is required, not
optional**:

| Cause | Trace |
|---|---|
| Data stream missing | Manager log: `WARNING: Error indexing document (type security_exception …)` |
| Agent accumulator full | Agent log: `WARNING: Agent buffer is full: Events may be lost.` (logged once per episode) |
| Line > 65,279 bytes | Agent log: one `ERROR: Large message size …` per read pass; following drops at debug level only |
| Agent killed, or stopped while offline | Nothing. The bookmark already covers the run, so it is never re-read. |
| Record with a different first key | Nothing: the decoder doesn't match, and the standard policy drops the line as unclassified |

Recovery is the next timer run. pve-sbom keeps the previous complete run and reports the node
as failed only past `max_age`.

### On a real node

[L] The production node runner (`src/pve_sbom/scanners/push/`) on a cluster node (40 guests) wrote 29 lines,
the longest 32,735 bytes, in 29 s. Its reassembled run matched an SSH scan of the same node. Delivery
through a real agent to a real manager was not part of that test.

---

## Alternatives

1. **Keep SSH. This is the recommended default.** It is the only option with on-demand runs and
   an immediate per-guest result. To tighten it, use a forced-command key, a dedicated key, and
   `from=` restrictions in `authorized_keys`.
2. **Node-side push straight to OpenSearch, without Wazuh.** [I] Use the same script and timer as in
   Step 1, but post bulk documents (or the NDJSON run) to a `pve-sbom-inbox` index with a
   write-only OpenSearch user per node. This avoids the 64 KB chunking, the engine content and the
   schema limits, and keeps the same manifest-based success check. The cost is an OpenSearch
   credential on each node instead of reusing the Wazuh channel.
3. **The Wazuh push design above.** Choose it when the only allowed channel from the hypervisors is
   the Wazuh agent.

---

## Could not verify

- **GA behaviour.** All findings, lab included, are from `v5.0.0-rc2` and the `5.0-rc` docs. GA could
  differ: re-run `poc/wazuh-push/` against GA before relying on it. In particular, recheck the line
  limit, the ×4 accumulator cap and whether a pushed `<batch>` still needs a restart.
- **A real cluster end to end.** The lab had one containerized agent and one manager. Not tested:
  several nodes pushing at once to one manager, a manager cluster (the output file must be on every
  manager node), agents on Proxmox itself, or a long-lived deployment where the stream rolls over.
- **The `wazuh-events-v5-other` variant** (no own stream or template). Designed, not run.
- **In-place truncation of the run file** (as opposed to rename and recreate).
- **Settled by the lab** (moved to [Lab results](#lab-results-500-rc2)): whether `event.original` is
  kept (yes, byte for byte for compact JSON); the exact steps to publish custom content (Content
  Manager API, plus the data stream and manager output file); duplication through the standard
  policy (only with unclassified indexing on; a pre-filter stops it); large runs end to end (they
  work only with a bigger agent batch).
- **Docs vs. source disagreement on Active Response.** The 5.0-rc page says Wazuh "stores the
  results of each active response" in `wazuh-active-responses*` (S25). The source and the repo docs
  show that this stream holds the **request** documents written by the Alerting channel, and that
  delivery is fire-and-forget with no result (S4, S7). This note follows the source.
- **Docs vs. source disagreement on command wodle output.** The repo's command
  `configuration.md` still describes 4.x-style per-line output (`ossec: output: ...`), while its
  `README.md` and `wm_command.c` produce one JSON event per run. This note follows the source.

## Sources

All `wazuh/wazuh` paths are at tag `v5.0.0-rc2`:
`https://github.com/wazuh/wazuh/blob/v5.0.0-rc2/<path>`.

| ID | Source | Covers |
|---|---|---|
| S1 | Release `v5.0.0-rc2` notes, https://github.com/wazuh/wazuh/releases/tag/v5.0.0-rc2 (published 2026-10-30). Tag and release list re-checked 2026-11-26: no `v5.0.0` GA tag or release. | 5.0 RC |
| S2 | https://groups.google.com/g/wazuh/c/aD4iCWMN4Yc (Aug 2026, secondary): 5.0 still beta, stable is 4.14.x | context |
| S3 | `docs/ref/modules/active-response/README.md` | 5.0-rc2 |
| S4 | `docs/ref/modules/active-response/architecture.md`; `framework/wazuh/core/indexer/active_response.py` (`AR_INDEX`, `EVENT_INDEX_PATTERN`, `AR_SCHEMA`) | 5.0-rc2 |
| S5 | `src/client-agent/src/https_client_bridge.c` (`bridge_on_task`, `bridge_dispatch_active_response`) | 5.0-rc2 |
| S6 | `src/os_execd/src/execd.c` (executable resolved under `AR_BINDIR`; stdout read only for `check_keys`) | 5.0-rc2 |
| S7 | `docs/ref/modules/task_manager/README.md` ("the manager never learns what came of it") | 5.0-rc2 |
| S8 | `api/api/spec/spec.yaml` (path list: no `/active-response`, no `/syscollector`, no run-command endpoint) | 5.0-rc2 |
| S9 | `docs/ref/modules/command/README.md`, `docs/ref/modules/command/configuration.md` | 5.0-rc2 |
| S10 | `src/wazuh_modules/src/wm_command.c` (`remote_commands` gate; truncation to `OS_MAXSTR`) | 5.0-rc2 |
| S11 | `src/shared/include/defs.h` (`OS_MAXSTR` = 65536); `src/logcollector/src/read_fullcommand.c`, `read_command.c`, `read_json.c` | 5.0-rc2 |
| S12 | `etc/internal_options.conf` (`logcollector.remote_commands=0`, `wazuh_command.remote_commands=0`, `sca.remote_commands=0`) | 5.0-rc2 |
| S13 | `src/config/src/localfile-config.c` (only `<command>` entries and remote targets are gated by `accept_remote`) | 5.0-rc2 |
| S14 | `docs/ref/modules/agent-management/centralized-configuration.md` | 5.0-rc2 |
| S15 | https://documentation.wazuh.com/5.0-rc/user-manual/capabilities/command-monitoring/requirements.html ("run with the privileges of the Wazuh agent ... root on Linux") | 5.0-rc docs |
| S16 | `src/wazuh_modules/src/main.c`, `src/wazuh_modules/CMakeLists.txt` (`WAZUH_RUNTIME_USER` set only for manager targets); `src/logcollector/src/main.c`, `src/os_execd/src/main.c` (group only); `src/client-agent/src/agentd.c` (agentd drops uid) | 5.0-rc2 |
| S17 | `docs/ref/modules/inventory-sync-server/api-reference.md` (allowlist, limits, response contract) | 5.0-rc2 |
| S18 | `src/wazuh_modules/inventory_sync_server/src/sync/stateIndexAllowlist.hpp` (`isAgentScopedStateIndex`) | 5.0-rc2 |
| S19 | `docs/ref/modules/utils/sync-protocol/README.md`, `integration-guide.md` ("internal Wazuh modules"; 1 MiB delta sessions) | 5.0-rc2 |
| S20 | `src/client-agent/https_client/src/syncIntake.hpp` (local `queue-sync` stream socket bypasses the 64 KB DGRAM queue; stateless stays on it) | 5.0-rc2 |
| S21 | `wazuh/wazuh-indexer-plugins` @ `v5.0.0-rc2`, `plugins/setup/src/main/resources/templates/`: `states/*.json` (`dynamic: strict`), `streams/events.json` (`wazuh-events-v5*`, `strict_allow_templates`, `process.io.text` keyword `ignore_above: 4096`, `event.original` not indexed, ISM `stream-events-policy`), `streams/active-responses.json`, `streams/raw.json` | 5.0-rc2 |
| S22 | `docs/ref/modules/engine/README.md` (standard/custom spaces, unclassified routing, content managed in the indexer via CMSync, decoders map to schema or `_tmp` fields only); `docs/ref/modules/engine/ref-output.md` (`wazuh-events-v5-` index rule) | 5.0-rc2 |
| S23 | `docs/ref/modules/engine/architecture.md` (`index_raw_events` to `wazuh-events-raw-v5`, off by default) | 5.0-rc2 |
| S24 | `docs/ref/architecture.md` (flows 2 and 3: `/stateless` vs `/stateful`, agent id cross-check) | 5.0-rc2 |
| S25 | https://documentation.wazuh.com/5.0-rc/user-manual/capabilities/active-response/how-it-works.html | 5.0-rc docs |
| S26 | https://github.com/wazuh/wazuh-agent README ("Work in progress ... not compatible with the official release") | n/a |
