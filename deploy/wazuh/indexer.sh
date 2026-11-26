#!/usr/bin/env bash
# One-time indexer-side setup for the wazuh-agent scanner (proxmox.scanner: wazuh-agent), on a
# Wazuh 5 deployment. Run as an indexer admin. Adapted from the lab in poc/wazuh-push/.
#
#   INDEXER_URL=https://wazuh-indexer:9200 INDEXER_USER=admin INDEXER_PASSWORD=... \
#   [INDEXER_CA=/path/root-ca.pem] deploy/wazuh/indexer.sh stream | content
#
#   stream   create the wazuh-events-v5-pvesbom data stream. The manager writes as the
#            `wazuh-manager` indexer user, which can index into wazuh-events-v5-* but cannot
#            create indices; without this every pushed line is dropped with a security_exception
#            (only a WARNING in the manager log). The index template is a clone of the stock
#            wazuh-events-v5-other template (same mappings, settings and ISM policy), only with its
#            own pattern. Re-run after a Wazuh upgrade.
#   content  publish the custom-space integration (integration.json) and decoder (decoder.yml)
#            through the Content Manager API, make the decoder the custom policy's root, and
#            promote draft -> test -> custom. The manager's CMSync then pulls it. Run once; it
#            creates new resources each time. The output file (pvesbom-output.yml) is not indexer
#            content: copy it to the manager by hand (see README.md) BEFORE running this.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
STREAM="${PVESBOM_STREAM:-wazuh-events-v5-pvesbom}"
CM=/_plugins/_content_manager
: "${INDEXER_URL:?}" "${INDEXER_USER:?}" "${INDEXER_PASSWORD:?}"
TLS=(--cacert "${INDEXER_CA:-/dev/null}"); [ -n "${INDEXER_CA:-}" ] || TLS=(-k)

idx() { local m=$1 p=$2; shift 2
  printf 'user = "%s:%s"\n' "$INDEXER_USER" "$INDEXER_PASSWORD" |
    curl -sS "${TLS[@]}" -K - -X "$m" "${INDEXER_URL%/}${p}" "$@"; }
j() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

stream() {
  local tpl; tpl="$(mktemp)"
  idx GET /_index_template/wazuh-events-v5-other-template | python3 -c '
import sys, json
t = json.load(sys.stdin)["index_templates"][0]["index_template"]
t["index_patterns"] = [sys.argv[1] + "*"]
t["priority"] = max(t.get("priority", 0), 1) + 1
t.setdefault("_meta", {})["cloned_from"] = "wazuh-events-v5-other-template"
json.dump(t, open(sys.argv[2], "w"))' "$STREAM" "$tpl"
  idx PUT "/_index_template/${STREAM}-template" -H 'Content-Type: application/json' --data-binary @"$tpl"; echo
  rm -f "$tpl"
  idx PUT "/_data_stream/${STREAM}"; echo
  idx GET "/_data_stream/${STREAM}" | j 'd["data_streams"][0]["name"] + " template=" + d["data_streams"][0]["template"]'
}

content() {
  local integ integ_id dec dec_id body changes
  integ=$(idx POST "$CM/integrations" -H 'Content-Type: application/json' --data-binary @"$HERE/integration.json")
  echo "integration: $integ"; integ_id=$(echo "$integ" | j 'd["message"]')

  body=$(python3 - "$HERE/decoder.yml" "$integ_id" <<'EOF'
import sys
body = open(sys.argv[1]).read().split("---", 1)[1]
print("---\nintegration: " + sys.argv[2] + "\nresource:\n" +
      "\n".join("  " + l if l.strip() else l for l in body.strip("\n").splitlines()))
EOF
)
  dec=$(idx POST "$CM/decoders" -H 'Content-Type: application/yaml' --data-binary "$body")
  echo "decoder: $dec"; dec_id=$(echo "$dec" | j 'd["message"]')

  idx PUT "$CM/policy/draft" -H 'Content-Type: application/json' -d @- <<EOF
{"resource": {
  "metadata": {"title": "pve-sbom custom policy", "author": "pve-sbom",
               "description": "Custom space: pve-sbom push records", "documentation": "", "references": []},
  "root_decoder": "${dec_id}", "integrations": ["${integ_id}"], "filters": [], "enrichments": [],
  "enabled": true, "index_unclassified_events": false, "index_discarded_events": false}}
EOF
  echo
  for space in draft test; do
    changes=$(idx GET "$CM/promote?space=$space")
    echo "promote $space: $changes"
    idx POST "$CM/promote" -H 'Content-Type: application/json' \
      -d "$(echo "$changes" | j "json.dumps({'space': '$space', 'changes': d['changes']})")"; echo
  done
  echo "Published. The manager's CMSync picks up the custom space on its next cycle."
}

case "${1:-}" in
  stream) stream ;;
  content) content ;;
  *) echo "usage: $0 stream|content" >&2; exit 2 ;;
esac
