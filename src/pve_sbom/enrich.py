"""Collector `enrich`: adds exploitation signals to every match and catalog doc with a CVE id,
from int_sources.kev (CISA KEV) and int_sources.epss (FIRST EPSS).

Fields written (null/false when unlisted): kev, kev_date_added, kev_due_date, kev_ransomware,
epss, epss_percentile, exploit_enriched_at.
"""
import logging

from int_sources import epss, kev
from int_sources.http import session
from pve_sbom import USER_AGENT, indices
from pve_sbom.timeutil import now_iso

log = logging.getLogger(__name__)
NAME = "enrich"

# Unlisted CVEs are reset too, so a CVE removed from KEV loses the flag.
SCRIPT = """
String c = ctx._source.cve_id;
def k = params.kev.get(c);
def e = params.epss.get(c);
ctx._source.kev = k != null;
ctx._source.kev_date_added = k != null ? k[0] : null;
ctx._source.kev_due_date = k != null ? k[1] : null;
ctx._source.kev_ransomware = k != null ? k[2] : null;
ctx._source.epss = e != null ? e[0] : null;
ctx._source.epss_percentile = e != null ? e[1] : null;
ctx._source.exploit_enriched_at = params.now;
"""


def run(ctx) -> None:
    try:
        http = session(USER_AGENT)
        kev_data, epss_data = kev.fetch(http), epss.fetch(http)
        now, total = now_iso(), 0
        for index in (indices.MATCHES, indices.CATALOG):
            # ship only the referenced slice of EPSS (~300k rows) as script params
            cves = ctx.store.distinct_values(index, "cve_id.keyword")
            if cves:
                total += ctx.store.update_by_query(index, {"exists": {"field": "cve_id"}}, SCRIPT, {
                    "kev": {c: kev_data[c] for c in cves if c in kev_data},
                    "epss": {c: epss_data[c] for c in cves if c in epss_data}, "now": now})
        log.info("enrich: %d KEV entries, %d EPSS rows, %d docs updated", len(kev_data), len(epss_data), total)
        ctx.store.report_status(NAME, ok=True, records=total)
    except Exception as e:
        ctx.store.report_status(NAME, ok=False, error=str(e)[:500])
        raise
