import pytest

from pve_sbom.packages import (CollectError, osv_ecosystem, parse_apk, parse_dpkg, parse_inventory,
                               parse_os_release, parse_rpm)


@pytest.mark.parametrize("fixture,os_id,eco,manager", [
    ("collect_debian_trixie.txt", "debian", "Debian:13", "dpkg"),
    ("collect_ubuntu_24_04.txt", "ubuntu", "Ubuntu:24.04", "dpkg"),
    ("collect_alpine_3_20.txt", "alpine", "Alpine:v3.20", "apk"),
    ("collect_ubi9.txt", "rhel", None, "rpm"),
])
def test_real_collect_output(fixture_text, fixture, os_id, eco, manager):
    """Fixtures are the real output of COLLECT_SCRIPT run in each distro's container image."""
    inv = parse_inventory(fixture_text(fixture))
    assert (inv.os_id, inv.ecosystem, inv.manager) == (os_id, eco, manager)
    assert len(inv.packages) > 10
    assert all(p.name and p.version and p.source_name and p.source_version for p in inv.packages)


def test_debian_source_packages(fixture_text):
    pkgs = {p.name: p for p in parse_inventory(fixture_text("collect_debian_trixie.txt")).packages}
    assert (pkgs["libssl3t64"].source_name, pkgs["libc6"].source_name) == ("openssl", "glibc")
    # binNMU: binary version carries +bN, the source version does not
    assert pkgs["bash"].version.startswith(pkgs["bash"].source_version + "+b")


def test_parse_dpkg_source_field_forms():
    pkgs = parse_dpkg([
        "installed\tapt\t3.0.3\t",
        "installed\tlibattr1\t1:2.5.2-3\tattr",
        "installed\tbash\t5.2.37-2+b10\tbash (5.2.37-2)",
        "config-files\tremoved-pkg\t1.0-1\t",       # removed, not purged: skipped
        "garbage line",
    ])
    assert [(p.name, p.source_name, p.source_version) for p in pkgs] == [
        ("apt", "apt", "3.0.3"), ("libattr1", "attr", "1:2.5.2-3"), ("bash", "bash", "5.2.37-2")]


def test_parse_apk_names_with_dashes():
    [p] = parse_apk(["alpine-baselayout-data-3.6.5-r0 x86_64 {alpine-baselayout} (GPL-2.0-only) [installed]"])
    assert (p.name, p.version, p.source_name) == ("alpine-baselayout-data", "3.6.5-r0", "alpine-baselayout")


def test_parse_rpm_sourcerpm_and_gpg_keys():
    pkgs = parse_rpm(["openssl-libs\t3.2.2-6.el9\topenssl-3.2.2-6.el9.src.rpm",
                      "gpg-pubkey\tfd431d51-4ae0493b\t(none)"])
    assert [(p.name, p.source_name, p.source_version) for p in pkgs] == [("openssl-libs", "openssl", "3.2.2-6.el9")]


@pytest.mark.parametrize("os_id,version,expected", [
    ("debian", "12", "Debian:12"), ("ubuntu", "22.04", "Ubuntu:22.04"), ("alpine", "3.21.2", "Alpine:v3.21"),
    ("rocky", "9.4", None), ("debian", None, None), (None, None, None),
])
def test_osv_ecosystem(os_id, version, expected):
    assert osv_ecosystem(os_id, version) == expected


def test_os_release_quotes():
    assert parse_os_release('ID="debian"\nVERSION_ID="13"\n') == ("debian", "13")


@pytest.mark.parametrize("output,message", [
    ("QEMU guest agent is not running", "unexpected output"),
    ("ID=foo\n@@pve-sbom-packages@@\nnone\n", "no supported package manager"),
    ("ID=debian\n@@pve-sbom-packages@@\ndpkg\n", "returned no packages"),
])
def test_collect_errors(output, message):
    with pytest.raises(CollectError, match=message):
        parse_inventory(output)
