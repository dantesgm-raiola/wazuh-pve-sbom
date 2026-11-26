# pve-sbom

Agentless package inventory (SBOM) and vulnerability matching for **Proxmox VE** nodes and
every VM and LXC container running on them. Results go to OpenSearch and come with ready-made
OpenSearch Dashboards.

- **Nothing to install in the guests.** Containers are read with `pct exec` and VMs with
  `qm guest exec` (needs `qemu-guest-agent`, which most Proxmox VMs already run), from the node.
  By default pve-sbom does that over SSH, with nothing installed on the nodes either; optionally
  the nodes push it through their Wazuh agent.
- **Matching against [OSV](https://osv.dev)** using each package's *source* package and
  version, which is how Debian, Ubuntu and Alpine publish their advisories.
- **Proxmox VE platform CVEs** from NVD, matched against each node's `pveversion`.
- **Exploitation signals:** CISA KEV membership and FIRST EPSS scores on every finding.
- **Self-cleaning:** upgraded packages, destroyed guests and fixed CVEs drop out on the next run.
- **Optional Wazuh add-on:** find nodes from a Wazuh agent group, and/or reuse Wazuh's own
  vulnerability results for the nodes.

Supported guests: Debian, Ubuntu and Alpine are inventoried *and* matched. RPM-based guests
(RHEL, Rocky, Alma, ...) are inventoried and appear in the SBOM, but are not matched yet.

## How it works

```
                      ┌──────────── stage: inventory ────────────┐
 Proxmox node ──ssh──▶│ platform   pveversion                    │──▶ pve-sbom-inventory
   ├─ pct exec  ─────▶│ hosts      node OS packages              │──▶ pve-sbom-packages
   └─ qm guest exec ─▶│ guests     every running VM / container  │──▶ pve-sbom-machines
                      └──────────────────────────────────────────┘
 NVD ──── int_sources ▶ stage: catalog    nvd                       ──▶ pve-sbom-catalog
 OSV, KEV, EPSS ───── ▶ stage: correlate  correlate_platform,       ──▶ pve-sbom-matches
                                          correlate_packages, enrich
                        stage: sbom       sbom                      ──▶ pve-sbom-sbom
                        every collector reports its last run       ──▶ pve-sbom-status
```

The repository holds three Python packages, installed together:

| Package | What it does | Needs |
|---|---|---|
| `pve_sbom` | The Proxmox tools: scanners (`scanners/ssh`, the default, and the node side of `scanners/push`), storage and matching in OpenSearch, SBOM, dashboards, the `pve-sbom` command | Proxmox nodes + OpenSearch |
| `int_sources` | Vulnerability intelligence: fetches and interprets NVD, OSV, CISA KEV and FIRST EPSS, plus distro version comparison. No Proxmox or OpenSearch code, so it can be reused elsewhere | Outbound HTTPS |
| `pve_wazuh` | Optional Wazuh add-on: node discovery from a Wazuh agent group; mirror of Wazuh's node package inventory and findings (`host_packages: wazuh`); the `wazuh-agent` scanner (`agent_scanner/`) | Wazuh 5.x indexer |

Dependencies only point one way: `pve_wazuh` → `pve_sbom` → `int_sources`. `pve_sbom` contains
no Wazuh code; add-ons plug into it through extension hooks (see [Development](#development))
and are imported only when their config section has `enabled: true`.

## Scanners: SSH (default) or the Wazuh agent

A scanner is how pve-sbom reads the nodes. You choose it with `proxmox.scanner`:

| | `ssh` (default) | `wazuh-agent` (optional, `pve_wazuh`) |
|---|---|---|
| How | pve-sbom connects to each node over SSH and reads it on the spot | each node scans itself on a timer; its Wazuh agent ships the result; pve-sbom reads it from the indexer |
| Installed on nodes | nothing | a one-file runner + systemd timer, and the Wazuh agent |
| Access needed | root SSH into the nodes | none into the nodes; a decoder, output and data stream on Wazuh |
| Freshness | when the inventory stage runs | as old as the node's last timer run |
| Failure details | immediate, per guest | after the fact: a run is used only when it arrived complete |
| Depends on Wazuh being up | no | yes |

Both run the same collection code (`pve_sbom.scanners.collect`): the same commands on the node,
the same parsing, the same documents. Only the transport differs. Guest problems such as a VM
without `qemu-guest-agent` look the same with either scanner.

**SSH is the default because it was measured working on a real 7-node cluster with nothing
installed, gives results on demand with exact per-guest errors, and doesn't depend on another
system being up.** The agent method only changes how results travel, at the cost of a node
runner, a custom decoder, chunked lines and an after-the-fact completeness check. It is worth it
only when inbound root SSH to the hypervisors is not allowed. The full reasoning and the
measurements are in
[`docs/decisions/0001-ssh-default-scanner.md`](docs/decisions/0001-ssh-default-scanner.md). Agent
setup: [`deploy/wazuh/README.md`](deploy/wazuh/README.md).

To reduce what the SSH key can do, see the forced-command option in the decision record.

## Quick start

```bash
python3 -m venv .venv && .venv/bin/pip install git+https://github.com/<owner>/pve-sbom
cp config.example.yml config.yml        # list one node per cluster
cp .env.example pve-sbom.env            # OpenSearch URL + credentials, SSH key
set -a; . ./pve-sbom.env; set +a

.venv/bin/pve-sbom nodes                         # which nodes will be scanned
.venv/bin/pve-sbom run --stage inventory --dry-run   # scan, write nothing
.venv/bin/pve-sbom run --stage all               # catalog -> inventory -> correlate -> sbom
.venv/bin/pve-sbom dashboards > dashboards.ndjson    # import in OpenSearch Dashboards
```

You need Python 3.10+, root SSH from this host to one node per cluster, and an OpenSearch user
that can write `pve-sbom-*`. For a real installation (service user, OpenSearch role, a restricted
SSH key, systemd timers, Wazuh, troubleshooting, what to expect on a real cluster), follow
**[DEPLOY.md](DEPLOY.md)**.

## Dashboards

`pve-sbom dashboards` generates them; import steps are in [DEPLOY.md](DEPLOY.md#8-dashboards).

| Dashboard | Shows |
|---|---|
| Proxmox Nodes | node findings, Proxmox VE versions, node SBOM |
| Proxmox Guests | guest findings, VM vs container, OS breakdown, guest SBOM, collection errors |
| Proxmox Findings | everything, known-exploited CVEs first, plus collector health |
| CVE Blast Radius | type `cve_id:"CVE-…"` in the search bar to list every affected machine |

If you change `PVE_SBOM_INDEX_PREFIX`, regenerate the dashboards with the same variable set.

## Data model

All indices use OpenSearch's dynamic mapping. String fields are `text` with a `.keyword`
sub-field, and timestamps are mapped as dates.

| Index | One document per | Key fields |
|---|---|---|
| `pve-sbom-packages` | machine × package | `asset_id`, `machine_kind` (`proxmox_host`/`qemu_vm`/`lxc_ct`), `package_name`, `package_version`, `source_package`, `source_version`, `os_ecosystem` |
| `pve-sbom-machines` | node or guest | `cluster`, `parent_host`, `guest_id`, `status`, `os_ecosystem`, `package_count`, `collect_error` |
| `pve-sbom-matches` | machine × vulnerability × source package | `cve_id`, `osv_id`, `severity`, `confidence`, `fixed_version`, `fix_available`, `binary_packages`, `kev`, `epss`, `first_seen`, `last_seen`, `source` (`osv`/`nvd`/`wazuh-native`) |
| `pve-sbom-catalog` | known vulnerability × product | `product`, `affected_to`, `fixed_version`, `confidence` |
| `pve-sbom-inventory` | node | Proxmox VE `version` |
| `pve-sbom-sbom` | package × scope (`fleet`/`host`/`guest`) | `versions_found`, `min_version`, `max_version`, `machine_count` |
| `pve-sbom-status` | collector | `ok`, `records_ingested`, `last_error`, `@timestamp` |

Asset ids: nodes are `proxmox-host:<node>`. Guests are `proxmox-guest:<cluster>:<vmid>`, so a
guest keeps its id and its findings' `first_seen` across live migration. For a node outside a
cluster, the node name replaces `<cluster>`.

`first_seen` is set when a finding first appears and never changes, so an alerting rule on
"`first_seen` in the last hour" only fires for new findings. A finding that is no longer
produced is deleted on the next complete correlation run.

### Confidence

- **high**: the source gave structured version data. For OSV this includes "affected, no fix
  released yet", shown as `fix_available: false`.
- **low**: the advisory names the product but has no usable version bound. NVD sometimes marks
  every Proxmox VE version vulnerable this way for long-fixed issues. These are kept for manual
  review; alert only on `confidence: high`.

## Wazuh add-on

Optional, off unless `wazuh.enabled: true`. It reads Wazuh 5 indices on the indexer, never the
Wazuh server API, and offers three independent features:

- **Node discovery:** every agent in a Wazuh agent group is scanned as a Proxmox node, at its
  IPv4 on a given interface (`wazuh-states-inventory-system` / `-networks`).
- **`host_packages: wazuh`:** the nodes' own packages and findings come from Wazuh's scanner
  (`source: wazuh-native`) instead of being scanned again. It runs right after the inventory,
  which then doesn't write node packages, so node findings are never doubled. Its health shows
  as `wazuh_mirror`.
- **`scanner: wazuh-agent`:** the push scanner (see [Scanners](#scanners-ssh-default-or-the-wazuh-agent)).

Setup: [DEPLOY.md](DEPLOY.md#9-optional-wazuh), and for the push scanner
[`deploy/wazuh/README.md`](deploy/wazuh/README.md). The research behind it, including the Wazuh
5.0 lab tests, is in [`docs/wazuh5-agent-collection.md`](docs/wazuh5-agent-collection.md).

## Limitations

- RPM-based guests are inventoried but not matched against OSV.
- Guests are only read while running. A stopped guest keeps its last inventory, marked
  `stopped`.
- VMs need a running `qemu-guest-agent`. Without it the VM appears with a `collect_error`.
  Windows VMs are not inventoried.
- OSV supplies CVSS only as a vector string, so `cvss` is empty for OSV findings, and many
  unfixed Debian CVEs have no severity yet. NVD findings do carry a score.
- NVD's coverage of Proxmox VE itself is sparse. Proxmox publishes most advisories on its own
  forum, which has no machine-readable feed.
- Cluster discovery reaches the other nodes by their corosync addresses through the seed node.
  If that doesn't suit your network, set `discover_cluster: false` and list every node.
- Guests of one node are read one after another, so a scan takes as long as the busiest node
  needs to enter all of its guests (minutes on an overloaded node with dozens of guests).

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/pytest                         # unit tests
# integration tests need a throwaway OpenSearch (they delete pve-sbom-* indices):
podman run -d -p 127.0.0.1:19200:9200 -e discovery.type=single-node \
  -e DISABLE_SECURITY_PLUGIN=true -e DISABLE_INSTALL_DEMO_CONFIG=true \
  docker.io/opensearchproject/opensearch:2.19.1
PVE_SBOM_IT_URL=http://127.0.0.1:19200 .venv/bin/pytest tests/integration
```

The `tests/fixtures/collect_*.txt` files are real output of the collection script in Debian 13,
Ubuntu 24.04, Alpine 3.20 and UBI 9 containers. Tests are laid out per package
(`tests/int_sources`, `tests/pve_sbom`, `tests/pve_wazuh`), and `tests/test_boundaries.py`
fails if a package imports against the dependency direction, if `pve_sbom` mentions Wazuh, or
if `pve_sbom` talks HTTP to anything but OpenSearch.

### Writing an add-on

An add-on is a package that registers an entry point in the `pve_sbom.extensions` group, named
after the config.yml section that enables it, and resolving to a `pve_sbom.extensions.Extension`:

```toml
[project.entry-points."pve_sbom.extensions"]
myaddon = "my_addon:extension"
```

An `Extension` can:
- validate its own config section,
- provide scanners (values for `proxmox.scanner`; a scanner returns one `NodeReport` per node,
  and `pve_sbom.inventory` writes them),
- add node sources for the ssh scanner (functions returning `Node`s, merged with `proxmox.nodes`
  before cluster discovery),
- provide host package sources (values for `proxmox.host_packages`, run after the inventory, with
  their own dashboard health tile).

`pve_wazuh` is the worked example of all four.

### Code layout of the scanners

```
pve_sbom/scanners/
  report.py      NodeReport / GuestReport: what a scan found on one node
  collect.py     the collection: pveversion, node packages, guest list, pct/qm exec (stdlib only)
  ssh/           scanner "ssh": node discovery, multiplexed ssh transport
  push/          node side of push scanners: node.py (runner) + records.py (line format, assemble)
pve_sbom/inventory.py           NodeReports -> documents, pruning (the same for every scanner)
pve_wazuh/agent_scanner/        scanner "wazuh-agent": reads pushed runs back from the indexer
tools/build_node_runner.py      builds the one-file node runner (dist/pve-sbom-node.pyz)
```

## License

TBD.

Proxmox® is a registered trademark of Proxmox Server Solutions GmbH. This project is not
affiliated with or endorsed by Proxmox Server Solutions GmbH.
