#!/usr/bin/env bash
# Toggle index_unclassified_events on the STANDARD policy: lab/standard-unclassified.sh true|false
# (keeps its enrichments/filters/enabled as they are).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/env.sh"
CUR=$(idx POST /wazuh-threatintel-policies/_search -H 'Content-Type: application/json' \
      -d '{"query":{"term":{"space.name":"standard"}}}')
BODY=$(echo "$CUR" | python3 -c '
import sys,json; d=json.load(sys.stdin)["hits"]["hits"][0]["_source"]["document"]
print(json.dumps({"resource":{"enrichments":d["enrichments"],"filters":d["filters"],"enabled":d["enabled"],
  "index_unclassified_events": sys.argv[1]=="true","index_discarded_events":d["index_discarded_events"]}}))' "$1")
idx PUT /_plugins/_content_manager/policy/standard -H 'Content-Type: application/json' -d "$BODY"; echo
