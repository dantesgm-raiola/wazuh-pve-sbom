#!/usr/bin/env bash
# Create the agent group 'proxmox' and push agent/agent.conf to it through the Server API.
# The agent never gets remote_commands=1: only a <localfile> that reads a file is pushed.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/env.sh"

api POST /groups -H 'Content-Type: application/json' -d '{"group_id":"proxmox"}' >/dev/null || true
api PUT /groups/proxmox/configuration -H 'Content-Type: application/xml' \
  --data-binary @"$POC/agent/agent.conf"
echo
