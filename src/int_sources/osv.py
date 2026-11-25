"""OSV.dev (https://osv.dev): which advisories affect a (package, version, ecosystem), and what
each one means for that package.

  - Distro advisories are keyed by **source** package and version (Debian `openssl`, not binary
    `libssl3t64`; Alpine origin `musl`), so query with those: binary names match nothing.
  - `query_batch` uses `POST /v1/querybatch`, which does the version-aware matching server-side
    and returns bare ids; `fetch_vulns` then gets each distinct id once with `GET /v1/vulns/{id}`.
  - `assess` reads one record for one package: fixed version, severity, CVE id, confidence.
    Severity is the distro's own rating (Debian urgency, Ubuntu priority) or a GHSA-style
    database_specific.severity; many Debian CVEs have none yet. OSV only carries CVSS as a
    vector string, so no score is computed.
  - confidence=high whenever OSV gave a structured range, including "affected, no fix yet"
    (fixed_version None); low only when the record has no range data at all.
"""
import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

import requests

from int_sources.versions import compare

log = logging.getLogger(__name__)
SOURCE = "osv"
BASE_URL = "https://api.osv.dev"
BATCH_SIZE = 500
FETCH_WORKERS = 8

_URGENCY = {"high": "high", "medium": "medium", "low": "low", "unimportant": "low"}
_UBUNTU = {"negligible": "low", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
_GHSA = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}

Key = tuple[str, str, str]   # (package, version, ecosystem)


def query_batch(session: requests.Session, keys: list[Key]) -> list[list[str]]:
    """Vulnerability ids per key, same order. Follows OSV's per-query next_page_token, which
    packages with very many advisories (e.g. the kernel) need."""
    results: list[list[str]] = []
    for i in range(0, len(keys), BATCH_SIZE):
        chunk = keys[i:i + BATCH_SIZE]
        queries = [{"package": {"name": n, "ecosystem": e}, "version": v} for n, v, e in chunk]
        ids: list[list[str]] = [[] for _ in chunk]
        pending = list(range(len(chunk)))
        while pending:
            resp = session.post(f"{BASE_URL}/v1/querybatch", json={"queries": [queries[j] for j in pending]}, timeout=60)
            resp.raise_for_status()
            next_pending = []
            for j, r in zip(pending, resp.json().get("results", [])):
                ids[j] += [v["id"] for v in r.get("vulns", [])]
                if r.get("next_page_token"):
                    queries[j] = {**queries[j], "page_token": r["next_page_token"]}
                    next_pending.append(j)
            pending = next_pending
        results += ids
    return results


def fetch_vulns(session: requests.Session, ids: set[str]) -> tuple[dict[str, dict], int]:
    """id -> record. Returns (records, failures); an id OSV no longer has is neither."""
    def one(vid):
        try:
            r = session.get(f"{BASE_URL}/v1/vulns/{vid}", timeout=30)
            if r.status_code == 404:
                return vid, None, False
            r.raise_for_status()
            return vid, r.json(), False
        except requests.RequestException as e:
            log.warning("OSV fetch %s failed: %s", vid, e)
            return vid, None, True

    records, failures = {}, 0
    with ThreadPoolExecutor(FETCH_WORKERS) as pool:
        for vid, rec, failed in pool.map(one, sorted(ids)):
            failures += failed
            if rec is not None:
                records[vid] = rec
    return records, failures


def affected_entry(vuln: dict, name: str, ecosystem: str) -> dict | None:
    """The `affected[]` entry for exactly this package and release. Must match the ecosystem
    exactly: one advisory carries separate ranges per release (Debian:12, Debian:13, ...)."""
    eco_base = ecosystem.split(":")[0]
    fallback = None
    for a in vuln.get("affected", []):
        pkg = a.get("package", {})
        if pkg.get("name") != name:
            continue
        if pkg.get("ecosystem") == ecosystem:
            return a
        # Ubuntu advisories may use "Ubuntu:24.04:LTS" while we query "Ubuntu:24.04"
        if pkg.get("ecosystem", "").startswith(ecosystem + ":") and eco_base == "Ubuntu":
            fallback = a
    return fallback


def fix_for(affected: dict, installed: str, ecosystem: str | None) -> tuple[str | None, bool]:
    """(lowest fixed version above `installed` or None, whether OSV gave structured ranges).

    "introduced: 0" with no "fixed" event is a structured answer too - affected, no fix released
    yet - so it still counts as ranged (high confidence). Only an entry with no ECOSYSTEM range
    at all is low confidence."""
    ranges = [r for r in affected.get("ranges", []) if r.get("type") == "ECOSYSTEM"]
    fixes = [e["fixed"] for r in ranges for e in r.get("events", []) if "fixed" in e]
    above = [f for f in fixes if compare(f, installed, ecosystem) > 0]
    best = None
    for f in above:
        if best is None or compare(f, best, ecosystem) < 0:
            best = f
    return best, bool(ranges)


def severity_of(affected: dict, vuln: dict, cve_id: str | None = None) -> str | None:
    """Distro rating, in order: Debian urgency, Ubuntu priority (per-CVE, in cves_map), the
    GHSA-style database_specific.severity."""
    urgency = str((affected.get("ecosystem_specific") or {}).get("urgency") or "").lower()
    if urgency in _URGENCY:
        return _URGENCY[urgency]
    cves = ((affected.get("database_specific") or {}).get("cves_map") or {}).get("cves") or []
    for c in cves:
        if cve_id is None or c.get("id") == cve_id:
            for s in c.get("severity") or []:
                if s.get("type") == "Ubuntu" and str(s.get("score")).lower() in _UBUNTU:
                    return _UBUNTU[str(s["score"]).lower()]
    for s in vuln.get("severity") or []:
        if s.get("type") == "Ubuntu" and str(s.get("score")).lower() in _UBUNTU:
            return _UBUNTU[str(s["score"]).lower()]
    return _GHSA.get(str((vuln.get("database_specific") or {}).get("severity") or "").lower())


def cve_of(vuln: dict) -> str:
    """Distro records carry the CVE in `upstream`, GHSA-style ones in `aliases`. A real CVE id
    lets KEV/EPSS enrichment match."""
    for v in (vuln.get("upstream") or []) + (vuln.get("aliases") or []):
        if v.startswith("CVE-"):
            return v
    return vuln["id"]


@dataclass(frozen=True)
class Assessment:
    """What one OSV record means for one installed package."""
    osv_id: str
    cve_id: str
    title: str
    severity: str | None
    confidence: str              # high | low
    fixed_version: str | None    # None: no fix released yet (or no range data, see confidence)
    url: str
    published: str | None


def assess(vuln: dict, name: str, version: str, ecosystem: str) -> Assessment | None:
    """None when the record has no entry for this package in this exact release."""
    affected = affected_entry(vuln, name, ecosystem)
    if affected is None:
        return None
    vid = vuln["id"]
    fixed, has_range = fix_for(affected, version, ecosystem)
    cve_id = cve_of(vuln)
    return Assessment(
        osv_id=vid, cve_id=cve_id,
        title=(vuln.get("summary") or vuln.get("details") or vid).split("\n")[0][:200],
        severity=severity_of(affected, vuln, cve_id),
        confidence="high" if has_range else "low",
        fixed_version=fixed,
        url=next((r["url"] for r in vuln.get("references", []) if r.get("type") == "ADVISORY"),
                 f"https://osv.dev/vulnerability/{vid}"),
        published=vuln.get("published"),
    )
