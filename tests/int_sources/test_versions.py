import pytest

from int_sources.versions import compare, version_in_range, version_key


@pytest.mark.parametrize("a,b,eco,expected", [
    ("5.2.21-2", "5.2.21-2+deb13u1", "Debian:13", -1),
    ("1.0~rc1", "1.0", "Debian:13", -1),
    ("1:2.0", "3.0", "Debian:13", 1),                 # epoch wins
    ("2.8.4ubuntu0.1", "2.8.3", "Ubuntu:24.04", 1),
    ("1.2.5-r3", "1.2.5-r4", "Alpine:v3.20", -1),     # apk release
    ("1.2.5-r10", "1.2.5-r4", "Alpine:v3.20", 1),
    ("9.1.2", "9.1.10", None, -1),
    ("8.0", "8.0.0", None, -1),
])
def test_compare(a, b, eco, expected):
    assert compare(a, b, eco) == expected


def test_version_key_unparseable():
    assert version_key("abc") == () and version_key(None) == ()


@pytest.mark.parametrize("installed,lo,lo_inc,hi,hi_inc,expected", [
    ("8.2.4", None, True, "8.2.5", False, True),
    ("8.2.5", None, True, "8.2.5", False, False),
    ("8.2.5", None, True, "8.2.5", True, True),
    ("7.4.0", "8.0", True, "8.2.5", False, False),
    ("9.0", "8.0", False, None, True, True),
    ("garbage", None, True, "9.0", False, False),     # unparseable never matches
])
def test_version_in_range(installed, lo, lo_inc, hi, hi_inc, expected):
    assert version_in_range(installed, lo, lo_inc, hi, hi_inc) is expected
