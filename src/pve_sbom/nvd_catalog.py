"""Collector `nvd`: CVEs for the Proxmox VE platform from NVD (int_sources.nvd) -> catalog.

Configured by `nvd.products` in config.yml (defaults to Proxmox VE). `label` is the `product`
written to the catalog and must equal the `product` the inventory uses (platform.PRODUCT).

NVD coverage of Proxmox VE is sparse - Proxmox publishes most advisories on its own forum, with
no machine-readable feed - so treat this as a floor, not a complete list.

Set NVD_API_KEY (free, https://nvd.nist.gov/developers/request-an-api-key) to raise the rate
limit from 5 to 50 requests per 30 s; it is optional at this call volume.
"""
import logging
import os

from int_sources import nvd
from int_sources.http import FeedError, session
from pve_sbom import USER_AGENT, indices
from pve_sbom.config import DEFAULT_NVD_PRODUCTS, section

log = logging.getLogger(__name__)
NAME = "nvd"


def run(ctx) -> None:
    products = section(ctx.cfg, "nvd").get("products") or DEFAULT_NVD_PRODUCTS
    api_key = os.environ.get("NVD_API_KEY")
    http = session(USER_AGENT)
    total, failures = 0, []
    for p in products:
        label = p["label"]
        try:
            vulns = nvd.fetch_cves(p.get("part", "a"), p["vendor"], p["product"], api_key, http)
            written, errors = ctx.store.bulk_upsert(indices.CATALOG, nvd.normalize(label, p["vendor"], p["product"], vulns))
            total += written
            if errors:
                failures.append(f"{label}: {errors} write errors")
            log.info("nvd[%s]: %d CVEs, %d catalog entries written", label, len(vulns), written)
        except FeedError as e:
            failures.append(f"{label}: {e}")
    for f in failures:
        log.error(f)
    ctx.store.report_status(NAME, ok=not failures, records=total, error="; ".join(failures) or None)
    if failures:
        raise RuntimeError(f"{len(failures)}/{len(products)} products failed")
