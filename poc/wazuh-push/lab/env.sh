# Shared settings for the lab scripts. Source it; don't run it.
POC="${POC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
LAB="${LAB:-pvesbom-lab}"
STATE_DIR="${STATE_DIR:-$POC/.state}"
AGENT_DATA="${AGENT_DATA:-$STATE_DIR/agent-data}"   # bind-mounted at /var/lib/pve-sbom/wazuh in the agent
INDEXER_PORT="${INDEXER_PORT:-19200}"
API_PORT="${API_PORT:-15500}"
INDEXER_HEAP="${INDEXER_HEAP:-2g}"
SUBNET="${SUBNET:-10.89.77}"                         # lab network 10.89.77.0/24

WAZUH_VERSION=5.0.0-rc2
WAZUH_TAG=v5.0.0-rc2
CERTS_BASE=https://packages-staging.xdrsiem.wazuh.info/pre-release/5.x/installation-assistant
# Pinned by digest (pulled 2026-11-25).
IMG_INDEXER="docker.io/wazuh/wazuh-indexer@sha256:ee3950aeb755eca4042cdbc701562de8c5307f0d37f0ebea147f0d6ca5c8e4b5"
IMG_MANAGER="docker.io/wazuh/wazuh-manager@sha256:a20c0323016f757543293dab8adaf8ac0ba497301b070ce8e253436b7d3b5d28"
IMG_AGENT="docker.io/wazuh/wazuh-agent@sha256:f28f472f47b6f18b89549d2ab13a8f0202b10d9300356026547fae1377222774"

SN="$STATE_DIR/wazuh-docker/single-node"
cred() { grep "^$1=" "$SN/config/credentials/$2.env" | cut -d= -f2-; }
ADMIN_PW() { cred WAZUH_INDEXER_ADMIN_PASSWORD indexer; }

# curl against the indexer as admin: idx GET /path [curl args...]
idx() { local m=$1 p=$2; shift 2
  curl -sk -u "admin:$(ADMIN_PW)" -X "$m" "https://127.0.0.1:${INDEXER_PORT}${p}" "$@"; }

# Server API bearer token (valid 15 min)
api_token() {
  printf 'user = "wazuh:%s"\n' "$(cred WAZUH_MANAGER_API_PASSWORD manager)" |
    curl -sfk -K - -X POST "https://127.0.0.1:${API_PORT}/security/user/authenticate?raw=true"
}
api() { local m=$1 p=$2; shift 2
  curl -sk -X "$m" -H "Authorization: Bearer $(api_token)" "https://127.0.0.1:${API_PORT}${p}" "$@"; }

# Fail fast when a container we are waiting on has exited.
alive() { [ "$(podman inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ] ||
  { echo "container $1 is not running; last logs:" >&2; podman logs --tail 30 "$1" >&2; exit 1; }; }
