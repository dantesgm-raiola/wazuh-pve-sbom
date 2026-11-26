#!/usr/bin/env bash
# Run a command with the lab environment loaded, e.g.: lab/q.sh idx GET /_cat/indices
HERE="$(cd "$(dirname "$0")" && pwd)"; . "$HERE/env.sh"
export INDEXER_PASSWORD="$(ADMIN_PW)" INDEXER_URL="https://127.0.0.1:${INDEXER_PORT}"
"$@"
