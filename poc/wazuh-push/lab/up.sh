#!/usr/bin/env bash
# Bring up a local Wazuh 5.0.0-rc2 lab with rootless podman:
# one indexer, one manager, one Linux agent, on a private network.
#
# Only two ports are published, both on 127.0.0.1:
#   ${INDEXER_PORT:-19200} -> indexer 9200     ${API_PORT:-15500} -> manager Server API 55000
# The agent talks to the manager inside the podman network (wazuh.manager:1517).
#
# Usage: lab/up.sh            (idempotent for certs/credentials; containers must not exist yet)
# State (certs, passwords, the agent's NDJSON dir) goes to $STATE_DIR (default: poc/wazuh-push/.state).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
POC="$(dirname "$HERE")"
. "$HERE/env.sh"

mkdir -p "$STATE_DIR"
cd "$STATE_DIR"

# --- 1. wazuh-docker at the pinned tag (cert + credential helpers) --------------------------------
if [ ! -d wazuh-docker ]; then
  git clone -q --depth 1 --branch "$WAZUH_TAG" https://github.com/wazuh/wazuh-docker.git wazuh-docker 2>/dev/null
fi
SN="$STATE_DIR/wazuh-docker/single-node"

# --- 2. certificates (official wazuh-certs-tool for this RC) ---------------------------------------
if [ ! -f "$SN/config/root-ca/certs/root-ca.pem" ]; then
  ( cd "$SN"
    curl -fsS -o wazuh-certs-tool.sh "$CERTS_BASE/wazuh-certs-tool-${WAZUH_VERSION}.sh"
    cat > config.yml <<'EOF'
nodes:
  indexer:
    - name: wazuh.indexer
      dns: "wazuh.indexer"
  manager:
    - name: wazuh.manager
      dns:
        - "wazuh.manager"
  dashboard:
    - name: wazuh.dashboard
      dns: "wazuh.dashboard"
EOF
    # The tool insists on uid 0; podman unshare gives us that inside the rootless user namespace.
    podman unshare bash ../tools/utils/deployment/certificates-conf.sh --cert --copy
    # Rootless equivalent of `--priv`: inside the user namespace, root(0) = our uid, 101 = wazuh.
    podman unshare chown -R 0:101 config/wazuh_indexer config/wazuh_manager config/root-ca
    podman unshare chmod 640 config/wazuh_indexer/certs/* config/wazuh_manager/certs/* config/root-ca/certs/*
    podman unshare chown 0:0 config/wazuh_indexer/certs/admin.pem config/wazuh_indexer/certs/admin-key.pem
    podman unshare chmod 600 config/wazuh_indexer/certs/admin.pem config/wazuh_indexer/certs/admin-key.pem
  )
fi

# --- 3. credentials --------------------------------------------------------------------------------
if [ ! -f "$SN/config/credentials/manager.env" ]; then
  ( cd "$SN" && bash ../tools/utils/deployment/credentials-conf.sh >/dev/null )
fi
for c in indexer manager; do
  podman secret exists "${LAB}-${c}-cred" || podman secret create "${LAB}-${c}-cred" "$SN/config/credentials/${c}.env" >/dev/null
done

# --- 4. network and volumes ------------------------------------------------------------------------
# No aardvark-dns needed: fixed addresses plus /etc/hosts entries on every container.
podman network exists "$LAB" ||
  podman network create --label "$LAB=1" --disable-dns --subnet "${SUBNET}.0/24" "$LAB" >/dev/null
HOSTS=(--add-host "wazuh.indexer:${SUBNET}.10" --add-host "wazuh.manager:${SUBNET}.11")
for v in indexer-data mgr-api mgr-etc mgr-logs mgr-queue mgr-multigroups mgr-data agent-etc; do
  podman volume exists "${LAB}-$v" || podman volume create --label "$LAB=1" "${LAB}-$v" >/dev/null
done
mkdir -p "$AGENT_DATA"

C="$SN/config"
# Re-running: the server containers hold no state outside the volumes, so recreate them (this also
# picks up new INDEXER_PORT/API_PORT values). An existing agent container is only started again.
podman rm -f -t 10 "${LAB}-indexer" "${LAB}-manager" >/dev/null 2>&1 || true
# --- 5. indexer ------------------------------------------------------------------------------------
podman run -d --name "${LAB}-indexer" --label "$LAB=1" --network "$LAB" --ip "${SUBNET}.10" "${HOSTS[@]}" \
  --hostname wazuh.indexer -p "127.0.0.1:${INDEXER_PORT}:9200" \
  --ulimit nofile=65536:65536 \
  --secret "${LAB}-indexer-cred,target=wazuh-credentials" \
  -e OPENSEARCH_JAVA_OPTS="-Xms${INDEXER_HEAP} -Xmx${INDEXER_HEAP}" -e bootstrap.memory_lock=false \
  -e network.host=0.0.0.0 -e node.name=wazuh.indexer \
  -e cluster.initial_cluster_manager_nodes=wazuh.indexer -e discovery.seed_hosts=wazuh.indexer \
  -e node.max_local_storage_nodes=1 -e plugins.security.allow_default_init_securityindex=true \
  -e "NODES_DN=CN=wazuh.indexer,OU=Wazuh,O=Wazuh,L=California,C=US" \
  -v "${LAB}-indexer-data:/var/lib/wazuh-indexer" \
  -v "$C/root-ca/certs/root-ca.pem:/usr/share/wazuh-indexer/config/certs/root-ca.pem:z" \
  -v "$C/wazuh_indexer/certs/wazuh.indexer-key.pem:/usr/share/wazuh-indexer/config/certs/indexer-key.pem:z" \
  -v "$C/wazuh_indexer/certs/wazuh.indexer.pem:/usr/share/wazuh-indexer/config/certs/indexer.pem:z" \
  -v "$C/wazuh_indexer/certs/admin.pem:/usr/share/wazuh-indexer/config/certs/admin.pem:z" \
  -v "$C/wazuh_indexer/certs/admin-key.pem:/usr/share/wazuh-indexer/config/certs/admin-key.pem:z" \
  "$IMG_INDEXER" >/dev/null
echo "indexer started; waiting for security plugin..."
until curl -fsk "https://127.0.0.1:${INDEXER_PORT}/_plugins/_security/health" 2>/dev/null | grep -q '"UP"'; do
  alive "${LAB}-indexer"; sleep 5; done
echo "indexer UP"

# --- 6. manager ------------------------------------------------------------------------------------
podman run -d --name "${LAB}-manager" --label "$LAB=1" --network "$LAB" --ip "${SUBNET}.11" "${HOSTS[@]}" \
  --hostname wazuh.manager -p "127.0.0.1:${API_PORT}:55000" \
  --ulimit nofile=65536:65536 \
  --secret "${LAB}-manager-cred,target=wazuh-credentials" \
  -e WAZUH_INDEXER_HOSTS=wazuh.indexer:9200 -e WAZUH_NODE_NAME=manager \
  -e WAZUH_CLUSTER_NODES=wazuh.manager -e WAZUH_CLUSTER_BIND_ADDR=wazuh.manager \
  -v "${LAB}-mgr-api:/var/wazuh-manager/api/configuration" \
  -v "${LAB}-mgr-etc:/etc/wazuh-manager" \
  -v "${LAB}-mgr-logs:/var/wazuh-manager/logs" \
  -v "${LAB}-mgr-queue:/var/wazuh-manager/queue" \
  -v "${LAB}-mgr-multigroups:/var/wazuh-manager/var/multigroups" \
  -v "${LAB}-mgr-data:/var/wazuh-manager/data" \
  -v "$C/root-ca/certs/root-ca.pem:/etc/wazuh-manager/ca/root-ca.pem:z" \
  -v "$C/root-ca/certs/root-ca.pem:/etc/wazuh-manager/certs/root-ca.pem:z" \
  -v "$C/root-ca/certs/root-ca.pem:/etc/wazuh-manager/certs/indexer-ca.pem:z" \
  -v "$C/wazuh_manager/certs/wazuh.manager.pem:/etc/wazuh-manager/certs/indexer-connector.pem:z" \
  -v "$C/wazuh_manager/certs/wazuh.manager-key.pem:/etc/wazuh-manager/certs/indexer-connector-key.pem:z" \
  -v "$C/wazuh_manager/certs/wazuh.manager-remoted.pem:/etc/wazuh-manager/certs/remoted.pem:z" \
  -v "$C/wazuh_manager/certs/wazuh.manager-remoted-key.pem:/etc/wazuh-manager/certs/remoted-key.pem:z" \
  -v "$C/wazuh_manager/certs/wazuh.manager-apid.pem:/etc/wazuh-manager/certs/apid.pem:z" \
  -v "$C/wazuh_manager/certs/wazuh.manager-apid-key.pem:/etc/wazuh-manager/certs/apid-key.pem:z" \
  "$IMG_MANAGER" >/dev/null
echo "manager started; waiting for Server API..."
until api_token >/dev/null 2>&1; do alive "${LAB}-manager"; sleep 5; done
echo "manager API up"

# --- 7. agent group 'proxmox' with the centrally pushed localfile -----------------------------------
"$HERE/push-agent-conf.sh"

# --- 8. agent --------------------------------------------------------------------------------------
if podman container exists "${LAB}-agent"; then
  # A disconnect test may have left it off the lab network.
  podman inspect "${LAB}-agent" --format '{{json .NetworkSettings.Networks}}' | grep -q "\"$LAB\"" ||
    podman network connect --ip "${SUBNET}.12" "$LAB" "${LAB}-agent"
  podman start "${LAB}-agent" >/dev/null
  until curl -sk -H "Authorization: Bearer $(api_token)" \
      "https://127.0.0.1:${API_PORT}/agents?name=pve1&select=status" | grep -q '"active"'; do sleep 5; done
  echo "existing agent pve1 restarted and active"
  echo "Lab is up. Indexer: https://127.0.0.1:${INDEXER_PORT}  API: https://127.0.0.1:${API_PORT}"
  exit 0
fi
TOKEN=$(api_token)
RESP=$(curl -sk -X POST "https://127.0.0.1:${API_PORT}/agents/enrollment-tokens" \
  -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" \
  -d '{"address": "wazuh.manager", "embed_ca": true}')
ENROLL=$(printf '%s' "$RESP" | sed -n 's/.*"token": *"\([^"]*\)".*/\1/p')
[ -n "$ENROLL" ] || { echo "token mint failed: $RESP" >&2; exit 1; }

podman run -d --name "${LAB}-agent" --label "$LAB=1" --network "$LAB" --ip "${SUBNET}.12" "${HOSTS[@]}" --hostname pve1 \
  -e "WAZUH_ENROLLMENT_TOKEN=${ENROLL}" -e WAZUH_AGENT_NAME=pve1 \
  -v "${LAB}-agent-etc:/var/ossec/etc" \
  -v "$AGENT_DATA:/var/lib/pve-sbom/wazuh:z" \
  "$IMG_AGENT" >/dev/null
echo "agent started; waiting for it to be active..."
until curl -sk -H "Authorization: Bearer $(api_token)" \
    "https://127.0.0.1:${API_PORT}/agents?name=pve1&select=status" | grep -q '"active"'; do sleep 5; done
AID=$(curl -sk -H "Authorization: Bearer $(api_token)" "https://127.0.0.1:${API_PORT}/agents?name=pve1&select=id" \
      | python3 -c 'import sys,json; print(json.load(sys.stdin)["data"]["affected_items"][0]["id"])')
curl -sk -X PUT -H "Authorization: Bearer $(api_token)" \
  "https://127.0.0.1:${API_PORT}/agents/${AID}/group/proxmox" >/dev/null
echo "agent pve1 (id ${AID}) active and assigned to group proxmox"
echo "Lab is up. Indexer: https://127.0.0.1:${INDEXER_PORT}  API: https://127.0.0.1:${API_PORT}"
