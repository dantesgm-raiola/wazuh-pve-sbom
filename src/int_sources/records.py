"""The catalog record: one known vulnerability x product, with its affected version range."""
import hashlib


def catalog_id(source: str, product: str, vuln_id: str, label: str = "") -> str:
    """Stable id, so storing the same record again updates it in place."""
    return hashlib.sha1(f"{source}|{product}|{vuln_id}|{label}".encode()).hexdigest()


def catalog_doc(*, source: str, product: str, cve_id: str | None, title: str, severity: str | None,
                cvss: float | None, affected_from: str | None, affected_to: str | None,
                from_inclusive: bool, to_inclusive: bool, fixed_version: str | None,
                published: str | None, url: str | None, confidence: str) -> dict:
    """confidence: "high" = structured version range, safe to match automatically; "low" = the
    advisory names the product but gives no usable version bound - surfaced for manual review."""
    return {
        "cve_id": cve_id, "product": product, "title": title, "severity": severity, "cvss": cvss,
        "affected_from": affected_from, "from_inclusive": from_inclusive,
        "affected_to": affected_to, "to_inclusive": to_inclusive, "fixed_version": fixed_version,
        "published": published, "source": source, "url": url, "confidence": confidence,
    }
