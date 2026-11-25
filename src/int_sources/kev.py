"""CISA Known Exploited Vulnerabilities (KEV) catalog: a free, unauthenticated bulk download."""
import requests

from int_sources.http import session as new_session

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch(session: requests.Session | None = None) -> dict[str, list]:
    """CVE id -> [dateAdded, dueDate, knownRansomwareCampaignUse]."""
    resp = (session or new_session()).get(URL, timeout=60)
    resp.raise_for_status()
    return {v["cveID"]: [v.get("dateAdded"), v.get("dueDate"), v.get("knownRansomwareCampaignUse")]
            for v in resp.json()["vulnerabilities"]}
