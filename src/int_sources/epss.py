"""FIRST EPSS daily scores: probability that a CVE is exploited in the next 30 days. A free,
unauthenticated bulk download of every scored CVE (~300k rows)."""
import csv
import gzip

import requests

from int_sources.http import session as new_session

URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def parse(text: str) -> dict[str, list]:
    """CSV -> CVE id -> [epss, percentile]."""
    lines = [line for line in text.splitlines() if not line.startswith("#")]  # model-version comment
    return {r["cve"]: [float(r["epss"]), float(r["percentile"])] for r in csv.DictReader(lines)}


def fetch(session: requests.Session | None = None) -> dict[str, list]:
    resp = (session or new_session()).get(URL, timeout=120)
    resp.raise_for_status()
    return parse(gzip.decompress(resp.content).decode())
