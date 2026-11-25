"""Version comparison: dpkg semantics for Debian/Ubuntu, apk release for Alpine, dotted-numeric
for product versions."""
import re

import debian.debian_support as debversion

_NUMERIC_RE = re.compile(r"\d+(?:\.\d+)*")


def version_key(version: str | None) -> tuple[int, ...]:
    """Dotted-numeric version -> tuple ("8.2.4" -> (8, 2, 4)). Deliberately simple: meant for
    product versions such as pve-manager's, not distro package versions (see compare()). An
    unparseable version returns () and so never matches an upper bound - a missed match rather
    than a false one."""
    m = _NUMERIC_RE.match(version.strip()) if version else None
    return tuple(int(p) for p in m.group(0).split(".")) if m else ()


def _is_debian_like(ecosystem: str | None) -> bool:
    return bool(ecosystem) and ecosystem.split(":")[0] in ("Debian", "Ubuntu")


_APK_REL_RE = re.compile(r"-r(\d+)$")


def _apk_key(version: str) -> tuple:
    """apk "1.2.5-r4" -> ((1, 2, 5), 4). Pre-release suffixes (_rc, _p) are ignored."""
    m = _APK_REL_RE.search(version)
    return (version_key(version), int(m.group(1)) if m else 0)


def compare(a: str, b: str, ecosystem: str | None = None) -> int:
    """-1/0/1. dpkg semantics (epochs, ~, revisions) for Debian/Ubuntu, apk package release
    (-rN) for Alpine, dotted-numeric otherwise."""
    if _is_debian_like(ecosystem):
        try:
            va, vb = debversion.Version(a), debversion.Version(b)
            return (va > vb) - (va < vb)
        except ValueError:
            pass
    if ecosystem and ecosystem.startswith("Alpine"):
        ka, kb = _apk_key(a), _apk_key(b)
    else:
        ka, kb = version_key(a), version_key(b)
    return (ka > kb) - (ka < kb)


def version_in_range(installed: str, affected_from: str | None, from_inclusive: bool,
                     affected_to: str | None, to_inclusive: bool) -> bool:
    """True if `installed` falls inside [affected_from, affected_to] (either bound optional)."""
    v = version_key(installed)
    if not v:
        return False
    if affected_from:
        lo = version_key(affected_from)
        if lo and (v < lo or (v == lo and not from_inclusive)):
            return False
    if affected_to:
        hi = version_key(affected_to)
        if hi and (v > hi or (v == hi and not to_inclusive)):
            return False
    return True
