#!/usr/bin/env bash
# Publish the pve-sbom custom-space content to a Wazuh 5.0.0-rc2 deployment:
#   1. install the output on the manager (outputs are files on the manager, not indexer content);
#   2. create the integration and decoder in the indexer's draft space (Content Manager API);
#   3. make the decoder the draft policy's root decoder;
#   4. promote draft -> test -> custom. The manager's CMSync then pulls the custom space.
# Needs: lab/env.sh variables (indexer URL and admin password) and podman access to the manager.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/../lab/env.sh"
CM=/_plugins/_content_manager
j() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

# 1. Output file on the manager. Must exist before the custom space is built.
podman exec -i "${LAB}-manager" sh -c '
  mkdir -p /etc/wazuh-manager/outputs/custom &&
  cat > /etc/wazuh-manager/outputs/custom/pvesbom-indexer.yml &&
  chown -R wazuh-manager:wazuh-manager /etc/wazuh-manager/outputs/custom &&
  chmod 750 /etc/wazuh-manager/outputs/custom && chmod 640 /etc/wazuh-manager/outputs/custom/*.yml' \
  < "$HERE/pvesbom-output.yml"
echo "output installed in /etc/wazuh-manager/outputs/custom/"

# 2. Integration and decoder in the draft space.
INTEG=$(idx POST "$CM/integrations" -H 'Content-Type: application/json' --data-binary @"$HERE/integration.json")
echo "integration: $INTEG"
INTEG_ID=$(echo "$INTEG" | j 'd["message"]')

DEC_BODY=$(python3 - "$HERE/decoder.yml" "$INTEG_ID" <<'EOF'
import sys
body = open(sys.argv[1]).read().split("---", 1)[1]
print("---\nintegration: " + sys.argv[2] + "\nresource:\n" +
      "\n".join("  " + l if l.strip() else l for l in body.strip("\n").splitlines()))
EOF
)
DEC=$(idx POST "$CM/decoders" -H 'Content-Type: application/yaml' --data-binary "$DEC_BODY")
echo "decoder: $DEC"
DEC_ID=$(echo "$DEC" | j 'd["message"]')

# 3. Draft policy: our decoder is the root, our integration the only one. Unclassified stays off.
idx PUT "$CM/policy/draft" -H 'Content-Type: application/json' -d @- <<EOF
{"resource": {
  "metadata": {"title": "pve-sbom custom policy", "author": "pve-sbom",
               "description": "Custom space: pve-sbom inventory only", "documentation": "", "references": []},
  "root_decoder": "${DEC_ID}",
  "integrations": ["${INTEG_ID}"],
  "filters": [], "enrichments": [],
  "enabled": true, "index_unclassified_events": false, "index_discarded_events": false}}
EOF
echo

# 4. Promote draft -> test -> custom, each time with the preview's own change list.
for space in draft test; do
  CHANGES=$(idx GET "$CM/promote?space=$space")
  echo "preview $space: $CHANGES"
  BODY=$(echo "$CHANGES" | j "json.dumps({'space': '$space', 'changes': d['changes']})")
  idx POST "$CM/promote" -H 'Content-Type: application/json' -d "$BODY"
  echo
done
echo "Published. CMSync on the manager picks up the custom space on its next cycle."
