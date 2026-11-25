# Can the Wazuh 5 agent replace SSH for collection?

Status: research note, 2026-11-25. No code has been changed.

## Verdict

**Only partly. The agent can push data on a schedule, but it can't replace on-demand SSH collection.**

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

**Recommendation.** Keep SSH as the default collector. Build the Wazuh push path only if removing
inbound root SSH to the hypervisors is a hard requirement. If you do build it, use the design in
[How-to](#how-to-scheduled-push-through-the-wazuh-5-agent). Before investing, consider the simpler
alternative in [Alternatives](#alternatives): the same node-side script posting straight to
OpenSearch.

**Release status caveat.** As of 2026-11-25, Wazuh 5.0.0 has not reached general availability. The
newest tag is `v5.0.0-rc2` (2026-10-30), and documentation.wazuh.com serves 5.0 as `5.0-rc` with
an "upcoming release that is still under development" banner. Everything below was checked against
`v5.0.0-rc2` and can still change before GA. [S1][S2]

How to read the markers: **[V]** = verified against the source cited. **[I]** = inferred, not
confirmed in a 5.x source. Source IDs (S1, S2, ...) are listed at the end.

---

## 1. Mechanisms in the Wazuh 5 agent

| Mechanism | Trigger | Output path | Size limit | Privileges | 5.x status | Source |
|---|---|---|---|---|---|---|
| **Active Response** | An Indexer Alerting monitor matches an indexed event. Its Active Response notification channel writes a doc to the `wazuh-active-responses` data stream. clusterd turns it into an `active_response` task. The agent picks the task up on its next `POST /control`. | **None.** The script's stdout is used only for the `check_keys` handshake. The task is marked `delivered` when it is handed out, with no ack after it runs. The script can only write its own `active-responses.log`. | n/a | root (execd keeps uid 0). Runs only executables already present in `active-response/bin/`. | Reworked in 5.0. No `<active-response>` or `<command>` in the manager config, and no API endpoint. | [V] S3 S4 S5 S6 S7 S8 |
| **Command wodle** (`<wodle name="command">`) | Schedule on the agent (`interval`, `time`, `day`, `wday`, `run_on_start`) | One JSON event per run (`process.io.text`, `process.exit_code`). Goes to `POST /stateless`, then the engine, then `wazuh-events-v5-<category>`. It is indexed only if a decoder classifies it, or if indexing of unclassified events is turned on. | **64 KB per event.** Longer output is truncated, and if the event still doesn't fit, only metadata is sent. | root on Linux | Present. Centrally pushed blocks need `wazuh_command.remote_commands=1` on the agent. | [V] S9 S10 S11 S12 S15 S16 S22 |
| **Logcollector `command` / `full_command`** | `frequency` on the agent | `command`: one event per line. `full_command`: one event for the whole output. Same path as above. | 64 KB per event (`OS_MAXSTR`) | root on Linux | Present. Centrally pushed blocks need `logcollector.remote_commands=1`. | [V] S11 S12 S13 |
| **Logcollector file (`json`, `syslog`, ...)** | Lines appended to a file | One event per line. Same path as above. | 64 KB per line | n/a (reads a file) | Present. Can be pushed centrally **without** `remote_commands`, because only command entries are gated. | [V] S13 S14 |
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

Engine decoders may write only schema fields or temporary `_` fields (S22). [I] So any custom
pve-sbom fields would have to travel inside `event.original` (or `message`) and be parsed by
pve-sbom.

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
| Return MBs of output per node | Only as many events of 64 KB or less each, by schedule |
| Know per node and per guest whether a run succeeded | Only by designing it into the data (manifest), and only after a delay |
| Store state, not time series | No custom states index. Events are time series, kept under the stream's ISM policy. |
| `pveversion` | [I] Can be derived from the node's `pve-manager` package in `wazuh-states-inventory-packages`, which pve_wazuh already reads. It can also go into the manifest. |
| `pvesh get /cluster/status` | Not available from Wazuh. Discovery by agent group already covers node lists. Cluster names can go into the manifest. |

---

## How-to: scheduled push through the Wazuh 5 agent

Use this only if you decide to remove SSH. Steps marked [I] were designed from the 5.0-rc2 sources
and docs but not tested.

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
5. Keep each line well under 64 KB (target 32 KB or less). The 64 KB limit includes logcollector's
   header (S11).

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
</agent_config>
```

- [I] Rotate the file only after logcollector has caught up. 5.0 fixed lost lines after in-place
  truncation (#40706 in S1). A file with no bookmark starts at its end (logcollector configuration
  doc), so avoid writing a new file per run.
- [I] Check the agent's `<agent><batch>` limits (1 MB / 10 s by default) and `logcollector.max_lines`
  against your largest node. About 30 guests × 3000 packages × 80 bytes is roughly 7 MB, which is
  about 230 lines of 32 KB per run.

### Step 3. Server configuration

1. **Decoder.** Add a custom-space integration and decoder that matches the events. In 5.0, content
   is managed in the indexer and pulled by the engine's CMSync; there are no files on the manager
   (S22). Match on `event.original` containing `"pve_sbom":1`. Set `wazuh.integration.category` to
   a dedicated value and fill the WCS fields you want to search on, such as `event.module` and
   `event.kind`. The payload stays in `event.original`.
2. **Output.** Add an output under `/etc/wazuh-manager/outputs/custom/` with
   `wazuh-indexer: {index: "wazuh-events-v5-pvesbom"}`. Index names must start with
   `wazuh-events-v5-` (S22).
3. **Index template (optional).** The default `wazuh-events-v5*` template stores `event.original`
   without indexing it (S21). pve-sbom filters on `wazuh.agent.id` and the decoder-set marker
   fields, then parses `_source.event.original`. [I] If you want `run_id` searchable, add a
   higher-priority template for `wazuh-events-v5-pvesbom*`. You would have to keep it compatible
   with what the engine writes.
4. **Retention.** Events streams use the ISM policy `stream-events-policy` (S21). Make sure a
   complete run stays readable for longer than the pve-sbom inventory interval.

[I] One unverified detail: whether the standard policy also indexes these lines, as unclassified
or under another category. Every policy receives a copy of each event (S22). Check this and add a
filter if needed.

### Step 4. How pve-sbom reads it and detects success

For each agent in the Wazuh group (the existing `discovery.agents_in_group`):

1. Find the newest `run_end` for `wazuh.agent.id` that pve-sbom has not processed yet.
2. Fetch all records with that `run_id`. The run is **complete** only if all of these hold:
   - `run_start` and `run_end` are both present;
   - the number of records equals `run_end.records`;
   - every guest has all `seq` 1..`of` chunks.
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
| Moving parts | ssh | node script + timer, localfile, engine decoder, output, ISM retention |
| Who can run code on the hypervisor | holder of the SSH key | config management (script). Also Wazuh group admins **only if** `remote_commands=1` (don't enable). |
| Depends on Wazuh 5 internals | no | yes: engine content format, `wazuh-events-v5` templates. Still RC as of today. |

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

- **GA behaviour.** All findings are from `v5.0.0-rc2` and the `5.0-rc` docs. GA could differ.
- **Event retention of `event.original`.** Whether the engine keeps `event.original` in the indexed
  document for a custom-space decoder. It is in the schema (S21) and decoders read it (S22), but no
  doc states it is always kept.
- **Custom-space event duplication.** The exact steps to author and publish a custom-space decoder
  and output through the 5.0 dashboard or indexer API, and whether the standard policy also indexes
  the same lines.
- **Large runs end to end.** Logcollector, batch and EPS behaviour with about 200–300 lines of 32 KB
  per node run.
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
| S1 | Release `v5.0.0-rc2` notes, https://github.com/wazuh/wazuh/releases/tag/v5.0.0-rc2 (published 2026-10-30). Tag list: no `v5.0.0` GA tag as of 2026-11-25. | 5.0 RC |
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
