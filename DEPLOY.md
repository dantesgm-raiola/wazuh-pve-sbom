# Deploying pve-sbom

This guide installs pve-sbom on a Linux host, connects it to your Proxmox VE nodes and an
OpenSearch cluster, and schedules it with systemd. It covers the default **SSH scanner**. The
optional **Wazuh agent scanner** has its own guide in
[`deploy/wazuh/README.md`](deploy/wazuh/README.md); read
[why SSH is the default](docs/decisions/0001-ssh-default-scanner.md) before choosing it.

1. [Before you start](#1-before-you-start)
2. [Install](#2-install)
3. [OpenSearch user and role](#3-opensearch-user-and-role)
4. [SSH access to the nodes](#4-ssh-access-to-the-nodes)
5. [Configuration](#5-configuration)
6. [First run and checks](#6-first-run-and-checks)
7. [Schedule it](#7-schedule-it)
8. [Dashboards](#8-dashboards)
9. [Optional: Wazuh](#9-optional-wazuh)
10. [What to expect](#10-what-to-expect)
11. [Troubleshooting](#11-troubleshooting)
12. [Upgrading and removing](#12-upgrading-and-removing)

## 1. Before you start

You need:

| What | Notes |
|---|---|
| A Linux host for pve-sbom | Python 3.10+ and the OpenSSH client. A small VM or container is enough: pve-sbom is mostly waiting on the nodes and the vulnerability feeds. |
| Proxmox VE nodes | pve-sbom reads them as `root` over SSH (`qm` and `pct` need root). Nothing gets installed on the nodes or in the guests. |
| OpenSearch 2.x or later | Wazuh's indexer works too. OpenSearch Dashboards for the dashboards. |
| Network | SSH (22/tcp) from pve-sbom to at least one node per cluster; the other members are reached through it. HTTPS to your OpenSearch, and out to `api.osv.dev`, `services.nvd.nist.gov`, `www.cisa.gov` and `epss.empiricalsecurity.com`. |
| In VMs | `qemu-guest-agent` running, or that VM's packages can't be read (it shows up with a `collect_error`). Containers need nothing. |

The paths below are the ones the systemd units expect: the program in `/opt/pve-sbom/venv`,
configuration in `/etc/pve-sbom/`, state in `/var/lib/pve-sbom/`, running as the system user
`pve-sbom`.

## 2. Install

```bash
useradd --system --home-dir /var/lib/pve-sbom --shell /usr/sbin/nologin pve-sbom
install -d -m 0750 -o root -g pve-sbom /etc/pve-sbom
install -d -m 0750 -o pve-sbom -g pve-sbom /var/lib/pve-sbom

python3 -m venv /opt/pve-sbom/venv
/opt/pve-sbom/venv/bin/pip install git+https://github.com/<owner>/pve-sbom
# or from a checkout:  /opt/pve-sbom/venv/bin/pip install .

/opt/pve-sbom/venv/bin/pve-sbom --help
```

## 3. OpenSearch user and role

Create a role that can write the `pve-sbom-*` indices only, and a dedicated user mapped to it.
With the security plugin's REST API:

```bash
OS=https://opensearch.example.com:9200
curl -u admin -X PUT $OS/_plugins/_security/api/roles/pve_sbom \
  -H 'Content-Type: application/json' -d @deploy/opensearch-role.json
curl -u admin -X PUT $OS/_plugins/_security/api/internalusers/pve_sbom \
  -H 'Content-Type: application/json' -d '{"password": "<a long random password>"}'
curl -u admin -X PUT $OS/_plugins/_security/api/rolesmapping/pve_sbom \
  -H 'Content-Type: application/json' -d '{"users": ["pve_sbom"]}'
```

The indices are created on the first write, with OpenSearch's default dynamic mapping. You
don't need to create templates.

## 4. SSH access to the nodes

Use a key for pve-sbom only.

```bash
ssh-keygen -t ed25519 -N '' -C pve-sbom -f /etc/pve-sbom/id_ed25519
chown pve-sbom:pve-sbom /etc/pve-sbom/id_ed25519 /etc/pve-sbom/id_ed25519.pub
chmod 0600 /etc/pve-sbom/id_ed25519
```

Add the public key to root's `authorized_keys` on **one node per cluster**. On Proxmox VE that
file is `/etc/pve/priv/authorized_keys` (`/root/.ssh/authorized_keys` links to it), and the
cluster filesystem shares it with every member. Restrict it to the pve-sbom host:

```bash
# on one node of each cluster
echo "from=\"<pve-sbom host IP>\",no-agent-forwarding,no-X11-forwarding,no-pty $(cat id_ed25519.pub)" \
  >> /etc/pve/priv/authorized_keys
```

`from=` applies to the connections pve-sbom makes through the seed node too: those arrive at
the other members from the seed's address. If you use `jump_through_seed: true` (the default),
also allow the seed nodes' cluster addresses, or set `jump_through_seed: false` when pve-sbom
can reach every node directly.

The key can still run any command as root. To narrow that, see the forced-command option in the
[decision record](docs/decisions/0001-ssh-default-scanner.md#what-ssh-costs-and-how-to-reduce-it).

**Host keys.** By default pve-sbom accepts a node's host key the first time and rejects any
change afterwards (`StrictHostKeyChecking=accept-new`), recording them in
`/var/lib/pve-sbom/.ssh/known_hosts`. To pin them up front instead, fill that file yourself and
set `PVE_SBOM_SSH_STRICT_HOST_KEYS=yes`.

## 5. Configuration

Two files, split on purpose: what to scan has no secrets, and the secrets have nothing else.

**`/etc/pve-sbom/pve-sbom.env`** from [`.env.example`](.env.example), mode 0600, owner root
(systemd reads it before dropping to the `pve-sbom` user):

```bash
install -m 0600 .env.example /etc/pve-sbom/pve-sbom.env
```

| Variable | |
|---|---|
| `PVE_SBOM_OPENSEARCH_URL`, `_USER`, `_PASSWORD` | the user from step 3; or `_CLIENT_CERT` and `_CLIENT_KEY` for certificate auth |
| `PVE_SBOM_OPENSEARCH_CA_CERT` | CA bundle for a private CA. TLS verification is always on unless `PVE_SBOM_OPENSEARCH_VERIFY=false`. |
| `PVE_SBOM_SSH_KEY` | `/etc/pve-sbom/id_ed25519` |
| `NVD_API_KEY` | optional; raises NVD's rate limit |
| `PVE_SBOM_INDEX_PREFIX` | optional; default `pve-sbom` |

**`/etc/pve-sbom/config.yml`** from [`config.example.yml`](config.example.yml), owner
`root:pve-sbom`, mode 0640. The minimum is one node per cluster:

```yaml
proxmox:
  nodes:
    - host: pve1.example.com     # any node; the rest of its cluster is found with pvesh
```

Settings worth knowing:

| Setting | Default | |
|---|---|---|
| `proxmox.scanner` | `ssh` | `wazuh-agent` needs the Wazuh add-on, see [section 9](#9-optional-wazuh) |
| `proxmox.discover_cluster` | `true` | ask each listed node for its cluster members |
| `proxmox.jump_through_seed` | `true` | reach discovered members through the node they were found from |
| `proxmox.parallel_nodes` | `4` | nodes scanned at once; guests within a node are always one at a time |
| `proxmox.guest_exec_timeout` | `60` | seconds per guest; raise it for busy nodes (see [section 10](#10-what-to-expect)) |
| `proxmox.host_packages` | `scan` | `off`, or `wazuh` with the add-on |
| `enrich.enabled` | `true` | CISA KEV and FIRST EPSS on every finding |

## 6. First run and checks

Run it exactly as the service will: same user, same environment file:

```bash
run() { systemd-run --quiet --wait --pipe --collect -p User=pve-sbom \
          -p EnvironmentFile=/etc/pve-sbom/pve-sbom.env -p Environment=HOME=/var/lib/pve-sbom \
          -p Environment=PVE_SBOM_CONFIG=/etc/pve-sbom/config.yml /opt/pve-sbom/venv/bin/pve-sbom "$@"; }

run nodes                                   # every node, its address and its cluster
run run --stage inventory --dry-run         # scan everything, write nothing
run run --stage all                         # the real thing
```

- `nodes` should list every member of every cluster. A node missing here is never scanned.
- `--dry-run` scans for real (it runs the commands on the nodes and guests) but only logs what
  it would write. Use it to see guest errors before any data lands.
- A full first run takes minutes, not seconds: see [section 10](#10-what-to-expect).

Afterwards, every collector has a health record:

```bash
curl -su pve_sbom "$OS/pve-sbom-status/_search?size=20" | python3 -m json.tool | grep -E '"collector"|"ok"|"last_error"'
```

`ok: 1` for each of `nvd`, `platform`, `hosts`, `guests`, `correlate_platform`,
`correlate_packages`, `enrich` and `sbom` means a complete run. A guest that couldn't be read
doesn't make `guests` fail. It is recorded on the guest itself (`collect_error` in
`pve-sbom-machines`), see the *Guests: Collection Errors* panel.

## 7. Schedule it

```bash
cp deploy/systemd/pve-sbom@.service deploy/systemd/pve-sbom@*.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now pve-sbom@catalog.timer pve-sbom@inventory.timer \
  pve-sbom@correlate.timer pve-sbom@sbom.timer
systemctl list-timers 'pve-sbom@*'
```

| Stage | Timer | Does |
|---|---|---|
| `catalog` | every 6 h | NVD CVEs for Proxmox VE |
| `inventory` | 01:00 and 13:00 | scans the nodes and guests |
| `correlate` | hourly at :20 | OSV matching, NVD platform matching, KEV/EPSS |
| `sbom` | hourly at :50 | the version-spread summary |

A stage carries on when one collector fails, records the failure, and exits non-zero, so a
failed stage shows in `systemctl --failed` and in the journal (`journalctl -u 'pve-sbom@*'`).
The service runs sandboxed (`ProtectSystem=strict`, `PrivateTmp`, no new privileges). It can
write only `/var/lib/pve-sbom`, where ssh keeps `known_hosts`.

## 8. Dashboards

```bash
run dashboards --format ndjson > pve-sbom-dashboards.ndjson
```

Import it in OpenSearch Dashboards under *Dashboards Management → Saved objects → Import*, or
`POST /api/saved_objects/_import?overwrite=true` with header `osd-xsrf: true`. You get four
dashboards: Proxmox Nodes, Proxmox Guests, Proxmox Findings and CVE Blast Radius, plus one index
pattern per index.

Generate the file with the same config and environment as the service. The node health tile
follows `proxmox.host_packages`, and every object id follows `PVE_SBOM_INDEX_PREFIX`. Regenerate
and re-import after changing either.

## 9. Optional: Wazuh

Everything Wazuh-related lives in the `pve_wazuh` add-on and is off unless `wazuh.enabled: true`.
It reads Wazuh 5 indices on the indexer, never the Wazuh server API. Give the pve-sbom OpenSearch
user the extra read role too:

```bash
curl -u admin -X PUT $OS/_plugins/_security/api/roles/pve_sbom_wazuh \
  -H 'Content-Type: application/json' -d @deploy/opensearch-role-wazuh.json
curl -u admin -X PUT $OS/_plugins/_security/api/rolesmapping/pve_sbom_wazuh \
  -H 'Content-Type: application/json' -d '{"users": ["pve_sbom"]}'
```

The add-on offers three independent features:

```yaml
wazuh:
  enabled: true
  agent_group: proxmox           # the Proxmox nodes' agent group
  management_interface: vmbr0
proxmox:
  # 1. node discovery: with the ssh scanner, every agent in the group is scanned too, at its
  #    IPv4 on management_interface. Nothing to set beyond the above.
  # 2. reuse Wazuh's own node inventory and findings instead of scanning the nodes' packages:
  host_packages: wazuh
  # 3. the push scanner: nodes scan themselves and ship the result through their agent
  # scanner: wazuh-agent          # needs the setup in deploy/wazuh/README.md
```

For the `wazuh-agent` scanner, follow [`deploy/wazuh/README.md`](deploy/wazuh/README.md). It
installs a small runner and timer on every node, plus a decoder, an output and a data stream on
Wazuh. Its default settings lose data silently in ways described there.

## 10. What to expect

Measured on a real 7-node cluster with 95 guests (48 running), from a machine on the same
network:

| | |
|---|---|
| `inventory` stage | about 6 min. Small nodes take seconds; the total is set by the busiest node, where every guest is entered one after another (3–4 s per `pct exec` on an overloaded node). |
| `correlate` stage | about 5 min: ~2,400 distinct package/version queries to OSV, then ~8,400 advisories fetched |
| Data | ~24,000 package docs, ~49,000 findings, ~6,800 SBOM rows |
| Guests that couldn't be read | 4–5 of 48: VMs without `qemu-guest-agent`, an appliance with no package manager, a Proxmox `qm guest exec` bug, and an occasional timeout on the busiest node |

Most findings have no severity: about 80% on that cluster. Most of its machines run Debian, whose
advisories often have no urgency assigned yet, and OSV carries CVSS only as a vector string, which
pve-sbom doesn't score. Filter on `kev: true`, `epss` and `fix_available` to triage, and
alert only on `confidence: high`.

## 11. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `nodes` lists only the seed | `pvesh get /cluster/status` failed on it (logged), or the node isn't in a cluster | check the warning in the log; list every node with `discover_cluster: false` |
| A node fails with `connection failed: ...` | pve-sbom lost the SSH connection to it, after one retry. The node keeps its previous data and nothing of it is pruned. | check reachability and `sshd` on that node; with jumps, check the seed can reach it |
| `Host key verification failed` | the node's host key changed (reinstall) | remove its line from `/var/lib/pve-sbom/.ssh/known_hosts` once you've confirmed why |
| Guest `collect_error`: `QEMU guest agent is not running` | no `qemu-guest-agent` in the VM, or the agent option is off in the VM's settings | install and enable the agent, or accept it |
| Guest `collect_error`: `no supported package manager found` | the guest has no dpkg, rpm or apk (appliances such as Home Assistant OS) | nothing to do |
| Guest `collect_error`: `... timed out after 90s` | the node was too busy to enter the guest in time | raise `proxmox.guest_exec_timeout` |
| Guest `collect_error`: `Wide character in die at .../RESTHandler.pm` | a Proxmox bug in `qm guest exec` with that VM's agent reply | none on the pve-sbom side; seen with one VM out of 48 |
| `correlate_packages` failed, findings not pruned | some OSV requests failed (network, rate limit). Old findings are kept on purpose. | the next run retries; check outbound HTTPS to `api.osv.dev` |
| `security_exception` / 403 in the log | the OpenSearch role is missing a permission or an index pattern | compare with `deploy/opensearch-role*.json` |
| Dashboards empty | wrong time range, or objects generated with another index prefix | the dashboards default to the last 90 days; regenerate with the service's environment |

## 12. Upgrading and removing

**Upgrade:**

```bash
/opt/pve-sbom/venv/bin/pip install -U git+https://github.com/<owner>/pve-sbom
```

Then regenerate and re-import the dashboards. Data, ids and `first_seen` dates carry over
between versions. Configuration changes to watch for:

- `proxmox.host_packages: ssh` is now `scan`. The old value is rejected with an error that
  names the valid values.
- The inventory stage's collectors are now `inventory` and `host_packages`, which matters for
  `--only`.

**Remove:**

```bash
systemctl disable --now 'pve-sbom@*.timer'
rm /etc/systemd/system/pve-sbom@*
rm -r /opt/pve-sbom /etc/pve-sbom /var/lib/pve-sbom && userdel pve-sbom
# remove the key line from /etc/pve/priv/authorized_keys on each cluster
# delete the data:  curl -u admin -X DELETE "$OS/pve-sbom-*"
```
