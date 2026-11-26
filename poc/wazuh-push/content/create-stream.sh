#!/usr/bin/env bash
# Create the wazuh-events-v5-pvesbom data stream ahead of time, as an indexer admin.
#
# Why: the manager writes as the `wazuh-manager` indexer user, whose role has only read+index on
# wazuh-events-v5-*. It cannot create indices or data streams, and 5.0.0-rc2 ships templates only
# for the eight category streams. Without this step every pve-sbom event fails with
#   security_exception: no permissions for [indices:admin/create] ... "_index":"wazuh-events-v5-pvesbom"
# and is dropped (a WARNING in the manager log is the only trace).
#
# The template is a verbatim clone of the stock wazuh-events-v5-other template (same WCS mappings,
# settings and ISM policy stream-events-policy), only with its own index pattern, so it stays
# compatible with what the engine writes. Re-run after upgrading Wazuh to pick up template changes.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/../lab/env.sh"
STREAM="${PVESBOM_STREAM:-wazuh-events-v5-pvesbom}"

idx GET /_index_template/wazuh-events-v5-other-template | python3 -c '
import sys, json
t = json.load(sys.stdin)["index_templates"][0]["index_template"]
t["index_patterns"] = [sys.argv[1] + "*"]
t["priority"] = max(t.get("priority", 0), 1) + 1
t.setdefault("_meta", {})["cloned_from"] = "wazuh-events-v5-other-template"
json.dump(t, open(sys.argv[2], "w"))' "$STREAM" "$STATE_DIR/pvesbom-template.json"
idx PUT "/_index_template/${STREAM}-template" -H 'Content-Type: application/json' \
  --data-binary @"$STATE_DIR/pvesbom-template.json"; echo
idx PUT "/_data_stream/${STREAM}"; echo
idx GET "/_data_stream/${STREAM}" | python3 -c '
import sys, json; d = json.load(sys.stdin)["data_streams"][0]
print(d["name"], "template:", d["template"], "backing:", [i["index_name"] for i in d["indices"]])'
