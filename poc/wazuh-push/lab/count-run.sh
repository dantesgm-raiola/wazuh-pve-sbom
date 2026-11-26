#!/usr/bin/env bash
# Count docs of one run in a stream by scanning _source (event.original is not searchable):
# lab/count-run.sh <run_id> [stream]
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/env.sh"
idx POST "/${2:-wazuh-events-*}/_search?size=10000&_source=event.original" -H 'Content-Type: application/json' \
  -d '{"query":{"match_all":{}}}' | python3 -c '
import sys, json, collections
c = collections.Counter()
for h in json.load(sys.stdin)["hits"]["hits"]:
    o = h["_source"].get("event", {}).get("original", "")
    if o.startswith("{\"pve_sbom\"") and json.loads(o).get("run_id") == sys.argv[1]:
        c[h["_index"]] += 1
print(dict(c) or "none")' "$1"
