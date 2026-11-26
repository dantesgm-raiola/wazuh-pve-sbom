"""Scanner `wazuh-agent` (proxmox.scanner: wazuh-agent): reads the runs that the nodes pushed
through their Wazuh agent, instead of connecting to the nodes.

On each node, pve-sbom's push runner (pve_sbom.scanners.push.node) runs on a timer and appends a
complete run of NDJSON lines to a file. The Wazuh agent's logcollector ships the file, and a
custom decoder and output on the manager index the lines into `wazuh.agent_scan.index`
(default wazuh-events-v5-pvesbom). Setup: deploy/wazuh/README.md. Why this is not the default:
docs/decisions/0001-ssh-default-scanner.md.

For every agent in wazuh.agent_group:
  1. its run_end records (event.action = run_end), newest first; trace.id is the run id,
  2. every record of that run from that agent (trace.id + wazuh.agent.id), parsed from
     event.original,
  3. pve_sbom.scanners.push.records.assemble() -> NodeReport.
A run that is not complete yet (lines still arriving) falls back to the previous one. No
complete run, or one older than agent_scan.max_age_hours, makes a failed NodeReport: the node
then keeps its previous data instead of being pruned.
"""
import datetime as dt
import logging

from pve_sbom.config import section
from pve_sbom.scanners import Scanner
from pve_sbom.scanners.push import records
from pve_sbom.scanners.report import NodeReport
from pve_sbom.timeutil import now_iso
from pve_wazuh.discovery import agents_in_group

log = logging.getLogger(__name__)
NAME = "wazuh-agent"
DEFAULT_INDEX = "wazuh-events-v5-pvesbom"
DEFAULT_MAX_AGE_HOURS = 26
RUNS_TRIED = 3
MAX_RUN_LINES = 10000


def settings(cfg: dict) -> tuple[str, float]:
    scan = section(cfg, "wazuh").get("agent_scan") or {}
    return scan.get("index", DEFAULT_INDEX), float(scan.get("max_age_hours", DEFAULT_MAX_AGE_HOURS))


def _original(source: dict) -> str | None:
    """event.original, whether the indexer returns it nested or as a dotted key."""
    return (source.get("event") or {}).get("original") or source.get("event.original")


def recent_run_ids(store, index: str, agent_id: str) -> list[str]:
    hits = store.search(index, {"size": RUNS_TRIED, "_source": ["trace.id", "@timestamp"],
                                "sort": [{"@timestamp": "desc"}],
                                "query": {"bool": {"filter": [{"term": {"wazuh.agent.id": agent_id}},
                                                              {"term": {"event.action": "run_end"}}]}}})
    ids = []
    for h in hits:
        run_id = (h["_source"].get("trace") or {}).get("id") or h["_source"].get("trace.id")
        if run_id and run_id not in ids:
            ids.append(run_id)
    return ids


def fetch_run(store, index: str, agent_id: str, run_id: str) -> list[dict]:
    hits = store.search(index, {"size": MAX_RUN_LINES, "_source": ["event.original"],
                                "query": {"bool": {"filter": [{"term": {"trace.id": run_id}},
                                                              {"term": {"wazuh.agent.id": agent_id}}]}}})
    if len(hits) >= MAX_RUN_LINES:
        raise records.IncompleteRun(f"more than {MAX_RUN_LINES} lines in one run")
    found = [records.parse_line(_original(h["_source"]) or "") for h in hits]
    return [r for r in found if r]


def _age_hours(collected_at: str) -> float:
    then = dt.datetime.fromisoformat(collected_at)
    return (dt.datetime.now(dt.timezone.utc) - then).total_seconds() / 3600


def scan_agent(store, index: str, max_age: float, agent: dict) -> NodeReport:
    name = agent["agent_name"]
    problems = []
    for run_id in recent_run_ids(store, index, agent["agent_id"]):
        try:
            report = records.assemble(fetch_run(store, index, agent["agent_id"], run_id))
        except records.IncompleteRun as e:
            problems.append(f"run {run_id}: {e}")
            continue
        age = _age_hours(report.collected_at)
        if age > max_age:
            return NodeReport(name=report.name, cluster=report.cluster, collected_at=report.collected_at,
                              failure=f"newest complete run {run_id} is {age:.1f} h old (max {max_age:g} h)")
        report.extra.update({"agent_id": agent["agent_id"], "agent_name": name})
        if problems:
            log.info("%s: using run %s (newer: %s)", name, run_id, "; ".join(problems))
        return report
    why = "; ".join(problems) or f"no run from agent {agent['agent_id']} in {index}"
    return NodeReport(name=name, cluster=None, collected_at=now_iso(), failure=why)


def scan(ctx) -> list[NodeReport]:
    index, max_age = settings(ctx.cfg)
    group = section(ctx.cfg, "wazuh")["agent_group"]
    agents = agents_in_group(ctx.store, group)
    reports = [scan_agent(ctx.store, index, max_age, a) for a in agents]
    log.info("wazuh-agent: %d agent(s) in group %r, %d with a complete run",
             len(agents), group, sum(1 for r in reports if not r.failure))
    return reports


SCANNER = Scanner(NAME, scan, "nodes push their own scan through the Wazuh agent; pve-sbom reads it from the indexer")
