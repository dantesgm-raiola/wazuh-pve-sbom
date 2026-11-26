"""Minimal OpenSearch client (plain `requests`, no opensearch-py dependency).

Connection settings come from the environment:

    PVE_SBOM_OPENSEARCH_URL          default https://localhost:9200
    PVE_SBOM_OPENSEARCH_USER         basic auth (optional)
    PVE_SBOM_OPENSEARCH_PASSWORD
    PVE_SBOM_OPENSEARCH_CLIENT_CERT  client-certificate auth instead of basic auth (optional)
    PVE_SBOM_OPENSEARCH_CLIENT_KEY
    PVE_SBOM_OPENSEARCH_CA_CERT      CA bundle used to verify the server certificate
    PVE_SBOM_OPENSEARCH_VERIFY       "false" disables TLS verification (not recommended)
    PVE_SBOM_OPENSEARCH_TIMEOUT      seconds, default 30

With `dry_run=True` every write is logged instead of sent; reads still go to OpenSearch.
"""
import json
import logging
import os
from typing import Iterable, Iterator

import requests

from pve_sbom import indices
from pve_sbom.timeutil import now_iso

log = logging.getLogger(__name__)

BULK_CHUNK = 1000

# Bulk script for match documents: keeps `first_seen` from the first time the document was
# created, updates everything else. A plain doc_as_upsert would reset first_seen on every run and
# every finding would look new to an alerting rule.
_KEEP_FIRST_SEEN = "def fs = ctx._source.first_seen; ctx._source.putAll(params.doc); if (fs != null) { ctx._source.first_seen = fs; }"


class Store:
    def __init__(self, url: str, auth=None, cert=None, verify: bool | str = True,
                 timeout: int = 30, dry_run: bool = False):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.dry_run = dry_run
        self.session = requests.Session()
        self.session.auth = auth
        self.session.cert = cert
        self.session.verify = verify

    @classmethod
    def from_env(cls, dry_run: bool = False) -> "Store":
        env = os.environ.get
        user, password = env("PVE_SBOM_OPENSEARCH_USER"), env("PVE_SBOM_OPENSEARCH_PASSWORD")
        cert, key = env("PVE_SBOM_OPENSEARCH_CLIENT_CERT"), env("PVE_SBOM_OPENSEARCH_CLIENT_KEY")
        ca = env("PVE_SBOM_OPENSEARCH_CA_CERT")
        verify: bool | str = ca if ca else env("PVE_SBOM_OPENSEARCH_VERIFY", "true").lower() not in ("0", "false", "no")
        return cls(
            url=env("PVE_SBOM_OPENSEARCH_URL", "https://localhost:9200"),
            auth=(user, password) if user and password else None,
            cert=(cert, key) if cert and key else None,
            verify=verify,
            timeout=int(env("PVE_SBOM_OPENSEARCH_TIMEOUT", "30")),
            dry_run=dry_run,
        )

    # -- writes ---------------------------------------------------------------------------

    def bulk_upsert(self, index: str, docs: Iterable[tuple[str, dict]],
                    keep_first_seen: bool = False) -> tuple[int, int]:
        """Upserts (id, doc) pairs. Returns (written, errors). Every index is keyed so re-runs
        update in place instead of duplicating. Uses refresh=wait_for so a prune that follows in
        the same run sees these writes."""
        docs = list(docs)
        if not docs:
            return 0, 0
        if self.dry_run:
            log.info("[dry-run] would upsert %d docs into %s; first: %s",
                     len(docs), index, json.dumps(docs[0][1], default=str)[:600])
            return len(docs), 0

        written = errors = 0
        for start in range(0, len(docs), BULK_CHUNK):
            lines = []
            for doc_id, doc in docs[start:start + BULK_CHUNK]:
                lines.append(json.dumps({"update": {"_index": index, "_id": doc_id}}))
                if keep_first_seen:
                    body = {"script": {"source": _KEEP_FIRST_SEEN, "lang": "painless", "params": {"doc": doc}},
                            "upsert": doc}
                else:
                    body = {"doc": doc, "doc_as_upsert": True}
                lines.append(json.dumps(body))
            resp = self.session.post(
                f"{self.url}/_bulk", params={"refresh": "wait_for"},
                headers={"Content-Type": "application/x-ndjson"},
                data="\n".join(lines) + "\n", timeout=self.timeout,
            )
            resp.raise_for_status()
            items = resp.json().get("items", [])
            failed = [i for i in items if i.get("update", {}).get("error")]
            if failed:
                log.error("%s: %d bulk errors, first: %s", index, len(failed), json.dumps(failed[0])[:600])
            written += len(items) - len(failed)
            errors += len(failed)
        return written, errors

    def delete_by_query(self, index: str, query: dict) -> int:
        """Deletes matching docs, returns how many. 0 if the index doesn't exist yet."""
        if self.dry_run:
            log.info("[dry-run] would delete from %s where %s", index, json.dumps(query))
            return 0
        resp = self.session.post(
            f"{self.url}/{index}/_delete_by_query", params={"conflicts": "proceed", "refresh": "true"},
            json={"query": query}, timeout=max(self.timeout, 120),
        )
        if resp.status_code == 404:
            return 0
        resp.raise_for_status()
        return resp.json().get("deleted", 0)

    def update_by_query(self, index: str, query: dict, script: str, params: dict | None = None) -> int:
        if self.dry_run:
            log.info("[dry-run] would update_by_query on %s", index)
            return 0
        resp = self.session.post(
            f"{self.url}/{index}/_update_by_query", params={"conflicts": "proceed", "refresh": "true"},
            json={"query": query, "script": {"source": script, "lang": "painless", "params": params or {}}},
            timeout=max(self.timeout, 120),
        )
        if resp.status_code == 404:
            return 0
        resp.raise_for_status()
        return resp.json().get("updated", 0)

    def report_status(self, collector: str, ok: bool, records: int = 0, error: str | None = None) -> None:
        """One health doc per collector in the status index, for the dashboards' health tiles."""
        doc = {"@timestamp": now_iso(), "collector": collector, "ok": 1 if ok else 0,
               "records_ingested": records, "last_error": error}
        self.bulk_upsert(indices.STATUS, [(collector, doc)])

    # -- reads ----------------------------------------------------------------------------

    def search_all(self, index: str, query: dict, page_size: int = 1000) -> Iterator[dict]:
        """Yields every matching `_source`, paginated with search_after. A missing index yields
        nothing; any other error (e.g. 403 from a missing role permission) raises."""
        body = {"size": page_size, "query": query, "sort": [{"_id": "asc"}]}
        while True:
            resp = self.session.post(f"{self.url}/{index}/_search", json=body, timeout=self.timeout)
            if resp.status_code == 404:
                return
            resp.raise_for_status()
            hits = resp.json()["hits"]["hits"]
            for hit in hits:
                yield hit["_source"]
            if len(hits) < page_size:
                return
            body["search_after"] = hits[-1]["sort"]

    def search(self, index: str, body: dict) -> list[dict]:
        """One search request; returns its hits. A missing index returns []."""
        resp = self.session.post(f"{self.url}/{index}/_search", json=body, timeout=self.timeout)
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        return resp.json()["hits"]["hits"]

    def distinct_values(self, index: str, field: str) -> set[str]:
        """All distinct values of a keyword field, via composite aggregation pages."""
        out: set[str] = set()
        after = None
        while True:
            agg = {"composite": {"size": 1000, "sources": [{"v": {"terms": {"field": field}}}]}}
            if after:
                agg["composite"]["after"] = after
            resp = self.session.post(f"{self.url}/{index}/_search", timeout=self.timeout,
                                     json={"size": 0, "aggs": {"values": agg}})
            if resp.status_code == 404:
                return out
            resp.raise_for_status()
            result = resp.json()["aggregations"]["values"]
            out.update(b["key"]["v"] for b in result["buckets"])
            after = result.get("after_key")
            if not after or not result["buckets"]:
                return out
