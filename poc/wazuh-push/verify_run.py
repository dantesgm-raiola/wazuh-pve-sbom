#!/usr/bin/env python3
"""Check that pve-sbom runs arrived complete in wazuh-events-v5-pvesbom, the way pve-sbom would read them.

  verify_run.py                         latest complete run of every agent (the pve-sbom read path)
  verify_run.py --run-id ID             one run (any agent unless --agent)
  verify_run.py --run-id ID --expect FILE   also compare each event.original with FILE byte for byte
  verify_run.py --probe ID              probe lines (gen_run.py --probe): which sizes arrived, intact?

Environment: INDEXER_URL (default https://127.0.0.1:19200), INDEXER_USER (admin), INDEXER_PASSWORD.
Exit status 0 only if every checked run is complete (and matches --expect).
"""
import argparse
import base64
import datetime as dt
import time
import json
import os
import ssl
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from pve_sbom.packages import MARKER, CollectError, parse_inventory  # noqa: E402  (parsers unchanged)

INDEX = os.environ.get("PVESBOM_INDEX", "wazuh-events-v5-pvesbom")
URL = os.environ.get("INDEXER_URL", "https://127.0.0.1:19200")
AUTH = base64.b64encode(f"{os.environ.get('INDEXER_USER', 'admin')}:{os.environ['INDEXER_PASSWORD']}".encode()).decode()
CTX = ssl.create_default_context()
CTX.check_hostname, CTX.verify_mode = False, ssl.CERT_NONE   # lab CA; pass a real CA in production


def search(body, index=INDEX):
    req = urllib.request.Request(f"{URL}/{index}/_search", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": f"Basic {AUTH}"})
    with urllib.request.urlopen(req, context=CTX) as r:
        return json.load(r)


def latest_run_ends():
    """Newest run_end per agent: one terms agg on wazuh.agent.id with a top_hits."""
    body = {"size": 0, "query": {"term": {"event.action": "run_end"}},
            "aggs": {"agents": {"terms": {"field": "wazuh.agent.id", "size": 10000},
                                "aggs": {"last": {"top_hits": {"size": 1, "sort": [{"@timestamp": "desc"}],
                                                               "_source": ["trace.id", "wazuh.agent", "@timestamp"]}}}}}}
    out = []
    for b in search(body)["aggregations"]["agents"]["buckets"]:
        s = b["last"]["hits"]["hits"][0]["_source"]
        out.append((s["wazuh"]["agent"]["id"], s["wazuh"]["agent"].get("name"), s["trace"]["id"]))
    return out


def fetch_run(run_id, agent_id=None):
    """All records of one run, ordered by their position in the run. Filtering on the agent id
    matters: run_id is written by the node, wazuh.agent.id is set by the manager."""
    filt = [{"term": {"trace.id": run_id}}]
    if agent_id:
        filt.append({"term": {"wazuh.agent.id": agent_id}})
    docs, after = [], None
    while True:
        body = {"size": 1000, "query": {"bool": {"filter": filt}},
                "sort": [{"event.sequence": "asc"}, {"wazuh.event.id": "asc"}],
                "_source": ["event.original", "@timestamp", "wazuh.agent.id", "wazuh.agent.name"]}
        if after:
            body["search_after"] = after
        hits = search(body)["hits"]["hits"]
        if not hits:
            return docs
        docs += hits
        after = hits[-1]["sort"]


def check_run(docs, expect=None):
    recs = [json.loads(d["_source"]["event.original"] if "event.original" in d["_source"]
                       else d["_source"]["event"]["original"]) for d in docs]
    problems = []
    ns = [r.get("n") for r in recs]
    dupes = len(ns) - len(set(ns))
    if dupes:
        problems.append(f"{dupes} duplicate records")
    start = next((r for r in recs if r["type"] == "run_start"), None)
    end = next((r for r in recs if r["type"] == "run_end"), None)
    if not start:
        problems.append("no run_start")
    if not end:
        problems.append("no run_end")
    uniq = {r["n"]: r for r in recs}
    if end and len(uniq) != end["records"]:
        missing = sorted(set(range(1, end["records"] + 1)) - set(uniq))
        problems.append(f"{len(uniq)}/{end['records']} records; missing n={missing[:20]}{'...' if len(missing) > 20 else ''}")
    # Arrival order (engine @timestamp) vs. position in the run.
    by_time = [json.loads(o)["n"] for o in
               (d["_source"]["event"]["original"] for d in sorted(docs, key=lambda d: d["_source"]["@timestamp"]))]
    out_of_order = sum(1 for a, b in zip(by_time, by_time[1:]) if b < a)
    guests, pkgs = {}, {}
    for r in uniq.values():
        if r["type"] == "guest":
            guests[r["vmid"]] = r
        elif r["type"] == "pkgs":
            pkgs.setdefault(r["vmid"], {})[r["seq"]] = r
    inventories, guest_errors = {}, 0
    for vmid, g in guests.items():
        if g.get("error"):
            guest_errors += 1
            continue
        got = pkgs.get(vmid, {})
        if sorted(got) != list(range(1, g["chunks"] + 1)):
            problems.append(f"guest {vmid}: chunks {sorted(got)} of {g['chunks']}")
            continue
        text = g["os_release"] + MARKER + "\n" + g["manager"] + "\n" + "".join(got[s]["lines"] for s in sorted(got))
        try:
            inventories[vmid] = parse_inventory(text)
        except CollectError as e:
            problems.append(f"guest {vmid}: {e}")
    byte_mismatch = None
    if expect:
        want = [ln for ln in Path(expect).read_text().splitlines() if ln]
        have = {json.loads(d["_source"]["event"]["original"])["n"]: d["_source"]["event"]["original"] for d in docs}
        byte_mismatch = sum(1 for i, ln in enumerate(want, 1) if have.get(i) != ln)
        if byte_mismatch:
            problems.append(f"{byte_mismatch} records differ from {expect}")
    ts = sorted(d["_source"]["@timestamp"] for d in docs)
    return {"complete": not problems, "problems": problems, "docs": len(docs), "unique_records": len(uniq),
            "expected_records": end["records"] if end else None, "guests": len(guests),
            "guest_errors": guest_errors, "packages": sum(len(i.packages) for i in inventories.values()),
            "arrival_out_of_order": out_of_order, "first_ts": ts[0] if ts else None, "last_ts": ts[-1] if ts else None,
            "byte_mismatch": byte_mismatch}


def check_probe(run_id):
    docs = fetch_run(run_id)
    rows = []
    for d in docs:
        o = d["_source"]["event"]["original"]
        r = json.loads(o)
        rows.append({"n": r["n"], "size": r["size"], "original_bytes": len(o.encode()),
                     "intact": len(o.encode()) == r["size"] and r["lines"].endswith("<END>")})
    return sorted(rows, key=lambda x: x["n"])


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--run-id")
    p.add_argument("--agent")
    p.add_argument("--expect")
    p.add_argument("--probe")
    p.add_argument("--wait", type=float, help="poll up to N seconds until --run-id is complete")
    p.add_argument("--written-at", help="ISO time the run was written (gen_run.py output), for latency")
    a = p.parse_args()
    if a.wait and a.run_id:
        t0, seen = time.time(), []
        while True:
            n = search({"size": 0, "track_total_hits": True,
                        "query": {"term": {"trace.id": a.run_id}}})["hits"]["total"]["value"]
            now = dt.datetime.now(dt.timezone.utc)
            if not seen or seen[-1][1] != n:
                seen.append((now.isoformat(timespec="seconds"), n))
                print(json.dumps({"t": seen[-1][0], "docs": n}), flush=True)
            res = check_run(fetch_run(a.run_id, a.agent), a.expect) if n else {"complete": False}
            if res["complete"] or time.time() - t0 > a.wait:
                break
            time.sleep(2)
        if a.written_at and res.get("last_ts"):
            w = dt.datetime.fromisoformat(a.written_at)
            last = dt.datetime.fromisoformat(res["last_ts"][:26] + "+00:00")
            res["engine_lag_s"] = round((last - w).total_seconds(), 1)
            res["searchable_after_s"] = round((now - w).total_seconds(), 1)
        print(json.dumps({"run_id": a.run_id, **res}))
        return 0 if res["complete"] else 1
    if a.probe:
        print(json.dumps(check_probe(a.probe), indent=1))
        return 0
    targets = [(a.agent, None, a.run_id)] if a.run_id else latest_run_ends()
    ok = True
    for agent_id, name, run_id in targets:
        res = check_run(fetch_run(run_id, agent_id), a.expect)
        ok &= res["complete"]
        print(json.dumps({"agent": agent_id, "name": name, "run_id": run_id, **res}))
    return 0 if ok and targets else 1


if __name__ == "__main__":
    sys.exit(main())
