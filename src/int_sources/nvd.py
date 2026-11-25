"""NVD CVE API 2.0: CVEs of one CPE product, as version-range catalog records.

An NVD API key (free, https://nvd.nist.gov/developers/request-an-api-key) raises the rate limit
from 5 to 50 requests per 30 s; pass it as `api_key`. Pages are fetched with a pause that keeps
under the limit either way.
"""
import time

import requests

from int_sources.http import session as new_session
from int_sources.records import catalog_doc, catalog_id

SOURCE = "nvd"
API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 200


def _severity(metrics: dict) -> tuple[str | None, float | None]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            m = entries[0]
            sev = m.get("baseSeverity") or m["cvssData"].get("baseSeverity")
            return (sev.lower() if sev else None), m["cvssData"].get("baseScore")
    return None, None


def fetch_cves(part: str, vendor: str, product: str, api_key: str | None = None,
               session: requests.Session | None = None) -> list[dict]:
    """Every CVE NVD lists for cpe:2.3:<part>:<vendor>:<product>, raw API records."""
    session = session or new_session()
    headers = {"apiKey": api_key} if api_key else {}
    pause = 0.6 if api_key else 6.0
    match = f"cpe:2.3:{part}:{vendor}:{product}:*:*:*:*:*:*:*:*"
    vulns, start = [], 0
    while True:
        resp = session.get(API_URL, headers=headers, timeout=30,
                           params={"virtualMatchString": match, "resultsPerPage": PAGE_SIZE, "startIndex": start})
        resp.raise_for_status()
        page = resp.json()
        batch = page.get("vulnerabilities", [])
        vulns += batch
        start += len(batch)
        if start >= page.get("totalResults", 0) or not batch:
            return vulns
        time.sleep(pause)


def _is_our_cpe(criteria: str, vendor: str, product: str) -> bool:
    parts = criteria.split(":")
    return len(parts) > 4 and parts[3] == vendor and parts[4] == product


def normalize(label: str, vendor: str, product: str, vulns: list[dict]) -> list[tuple[str, dict]]:
    """Raw NVD records -> (id, catalog record) pairs, one per vulnerable version range of
    vendor:product. `label` becomes the record's `product`."""
    docs = []
    for v in vulns:
        cve = v["cve"]
        cve_id = cve["id"]
        title = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), cve_id)
        severity, cvss = _severity(cve.get("metrics", {}))
        refs = cve.get("references") or []
        url = refs[0].get("url") if refs else None

        ranges = []  # (from, from_inclusive, to, to_inclusive, confidence)
        for conf in cve.get("configurations", []):
            for node in conf.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    if not m.get("vulnerable") or not _is_our_cpe(m["criteria"], vendor, product):
                        continue
                    si, se = m.get("versionStartIncluding"), m.get("versionStartExcluding")
                    ei, ee = m.get("versionEndIncluding"), m.get("versionEndExcluding")
                    fields = m["criteria"].split(":")
                    cpe_version = fields[5] if len(fields) > 5 else "*"
                    if si or se or ei or ee:
                        ranges.append((si or se, si is not None, ei or ee, ei is not None, "high"))
                    elif cpe_version not in ("*", "-"):
                        ranges.append((cpe_version, True, cpe_version, True, "high"))
                    else:
                        # "vulnerable" with no version bound at all. Treating that as "every
                        # version, forever" produces false matches on releases fixed years ago,
                        # so it becomes a low-confidence entry for manual review instead.
                        ranges.append((None, True, None, True, "low"))

        for i, (lo, lo_inc, hi, hi_inc, confidence) in enumerate(ranges):
            docs.append((catalog_id(SOURCE, label, cve_id, str(i)), catalog_doc(
                source=SOURCE, product=label, cve_id=cve_id, title=title, severity=severity, cvss=cvss,
                affected_from=lo, affected_to=hi, from_inclusive=lo_inc, to_inclusive=hi_inc,
                fixed_version=hi if hi and not hi_inc else None,
                published=cve.get("published"), url=url, confidence=confidence,
            )))
    return docs
