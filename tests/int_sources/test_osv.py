from int_sources import osv


def test_affected_entry_exact_ecosystem(osv_record):
    alpine = osv_record("ALPINE-CVE-2026-107891")
    assert osv.affected_entry(alpine, "musl", "Alpine:v3.21")["ranges"][0]["events"][1]["fixed"] == "1.2.5-r12"
    assert osv.affected_entry(alpine, "musl", "Alpine:v3.99") is None


def test_ubuntu_lts_suffix_and_priority(osv_record):
    usn = osv_record("USN-8996-1")
    affected = osv.affected_entry(usn, "apt", "Ubuntu:24.04")
    assert affected["package"]["ecosystem"] == "Ubuntu:24.04:LTS"
    assert osv.severity_of(affected, usn, "CVE-2026-109518") == "high"
    assert osv.fix_for(affected, "2.8.3", "Ubuntu:24.04") == ("2.8.4ubuntu0.1", True)


def test_fix_for_alpine_release_and_no_fix():
    affected = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.5-r4"}]}]}
    assert osv.fix_for(affected, "1.2.5-r3", "Alpine:v3.20") == ("1.2.5-r4", True)
    unfixed = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}
    assert osv.fix_for(unfixed, "1.0", "Debian:13") == (None, True)   # affected, no fix yet: still ranged
    assert osv.fix_for({}, "1.0", "Debian:13") == (None, False)


def test_fix_for_picks_lowest_fix_above_installed():
    affected = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.18.10"}]},
                           {"type": "ECOSYSTEM", "events": [{"introduced": "2.19"}, {"fixed": "2.21.4"}]}]}
    assert osv.fix_for(affected, "2.21.2", None) == ("2.21.4", True)


def test_cve_of_prefers_cve_ids():
    assert osv.cve_of({"id": "DSA-1", "upstream": ["CVE-2025-1"]}) == "CVE-2025-1"
    assert osv.cve_of({"id": "GHSA-x", "aliases": ["CVE-2025-2"]}) == "CVE-2025-2"
    assert osv.cve_of({"id": "MAL-1"}) == "MAL-1"


def test_assess(osv_record):
    dsa = osv_record("DSA-6607-1")
    a = osv.assess(dsa, "apt", "3.0.3", "Debian:13")
    assert (a.osv_id, a.fixed_version, a.confidence) == ("DSA-6607-1", "3.0.4", "high")
    assert a.cve_id.startswith("CVE-") and a.title
    assert osv.assess(dsa, "apt", "3.0.3", "Debian:12") is None          # other release: no entry
    assert osv.assess(dsa, "not-apt", "3.0.3", "Debian:13") is None


def test_minimal_record_falls_back_to_osv_url():
    vuln = {"id": "OSV-1", "affected": [{"package": {"name": "p", "ecosystem": "Debian:13"}}]}
    a = osv.assess(vuln, "p", "1.0", "Debian:13")
    assert (a.cve_id, a.title, a.confidence, a.severity) == ("OSV-1", "OSV-1", "low", None)
    assert a.url == "https://osv.dev/vulnerability/OSV-1"
