#!/usr/bin/env bash
# Tear the lab down: every container, volume, network and secret labelled/named for it.
# Pass --purge to also delete $STATE_DIR (certs, passwords, agent data).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/env.sh"

ids=$(podman ps -aq --filter "label=$LAB=1")
[ -n "$ids" ] && podman rm -f -t 10 $ids >/dev/null
vols=$(podman volume ls -q --filter "label=$LAB=1")
[ -n "$vols" ] && podman volume rm -f $vols >/dev/null
podman network exists "$LAB" && podman network rm -f "$LAB" >/dev/null
for s in $(podman secret ls --format '{{.Name}}' | grep "^${LAB}-"); do podman secret rm "$s" >/dev/null; done
if [ "${1:-}" = "--purge" ]; then
  podman unshare rm -rf "$STATE_DIR"
fi
echo "left over:"
podman ps -a --filter "label=$LAB=1" --format '  container {{.Names}}'
podman volume ls --filter "label=$LAB=1" --format '  volume {{.Name}}'
podman network ls --format '{{.Name}}' | grep -x "$LAB" | sed 's/^/  network /'
podman secret ls --format '{{.Name}}' | grep "^${LAB}-" | sed 's/^/  secret /'
true
