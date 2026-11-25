from int_sources import epss, http, nvd


def test_epss_parse():
    text = "#model_version:v2025.03.14,score_date:2026-01-01\ncve,epss,percentile\nCVE-2024-1,0.5,0.9\n"
    assert epss.parse(text) == {"CVE-2024-1": [0.5, 0.9]}


def _cpe(version="*", **bounds):
    return {"vulnerable": True, "criteria": f"cpe:2.3:a:proxmox:virtual_environment:{version}:*:*:*:*:*:*:*", **bounds}


def test_nvd_normalize_ranges_and_low_confidence():
    vulns = [{"cve": {
        "id": "CVE-2099-1", "published": "2099-01-01T00:00:00",
        "descriptions": [{"lang": "en", "value": "test"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH", "baseScore": 8.1}}]},
        "configurations": [{"nodes": [{"cpeMatch": [
            _cpe(versionEndExcluding="8.2.5"),
            _cpe("7.4"),
            _cpe(),                                                         # no bound at all
            {"vulnerable": True, "criteria": "cpe:2.3:a:other:thing:*:*:*:*:*:*:*:*"},  # not ours
        ]}]}],
    }}]
    docs = [d for _, d in nvd.normalize("pve", "proxmox", "virtual_environment", vulns)]
    assert [(d["affected_to"], d["to_inclusive"], d["fixed_version"], d["confidence"]) for d in docs] == [
        ("8.2.5", False, "8.2.5", "high"), ("7.4", True, None, "high"), (None, True, None, "low")]
    assert {(d["product"], d["source"], d["severity"], d["cvss"]) for d in docs} == {("pve", "nvd", "high", 8.1)}


def test_user_agent_names_the_caller():
    assert http.session().headers["User-Agent"].startswith("int-sources/")
    assert http.session("pve-sbom/1.0").headers["User-Agent"].startswith("pve-sbom/1.0 int-sources/")
