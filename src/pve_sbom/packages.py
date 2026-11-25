"""Package inventory of one machine (node or guest) from a single shell script run inside it.

The script prints /etc/os-release, a marker line, the package manager it found, then one line
per installed package. One round trip per machine instead of one per command.

Matching against OSV needs the **source** package (Debian `openssl`, not binary `libssl3t64`;
Alpine origin `musl`): OSV's distro advisories are keyed by source package, so binary names
silently match nothing. dpkg's `${Source}` field is empty when source == binary name, "name"
when only the name differs, and "name (version)" when the version differs too (binNMUs).
Packages that are removed but not purged (dpkg "config-files") are skipped.
"""
from dataclasses import dataclass, field

MARKER = "@@pve-sbom-packages@@"

COLLECT_SCRIPT = r"""cat /etc/os-release 2>/dev/null
echo @@pve-sbom-packages@@
if command -v dpkg-query >/dev/null 2>&1; then
  echo dpkg
  dpkg-query -W -f '${db:Status-Status}\t${Package}\t${Version}\t${Source}\n'
elif command -v rpm >/dev/null 2>&1; then
  echo rpm
  rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n'
elif command -v apk >/dev/null 2>&1; then
  echo apk
  apk list -I 2>/dev/null
else
  echo none
fi
"""


class CollectError(RuntimeError):
    pass


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    source_name: str
    source_version: str


@dataclass
class Inventory:
    os_id: str | None
    os_version: str | None
    ecosystem: str | None   # OSV ecosystem, None when unsupported
    manager: str            # dpkg | rpm | apk
    packages: list[Package] = field(default_factory=list)


def parse_os_release(text: str) -> tuple[str | None, str | None]:
    values = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip().strip('"').strip("'")
    return values.get("ID"), values.get("VERSION_ID")


def osv_ecosystem(os_id: str | None, version_id: str | None) -> str | None:
    """OSV ecosystem name for a distro release. RPM-family distros are collected but not mapped
    (their OSV ecosystems use different version/package conventions - not implemented yet)."""
    if not os_id or not version_id:
        return None
    if os_id == "debian":
        return f"Debian:{version_id.split('.')[0]}"
    if os_id == "ubuntu":
        return f"Ubuntu:{version_id}"
    if os_id == "alpine":
        parts = version_id.split(".")
        return f"Alpine:v{parts[0]}.{parts[1]}" if len(parts) >= 2 else None
    return None


def parse_dpkg(lines: list[str]) -> list[Package]:
    out = []
    for line in lines:
        cols = line.split("\t")
        if len(cols) < 3 or cols[0] != "installed":
            continue
        name, version = cols[1], cols[2]
        source = cols[3].strip() if len(cols) > 3 else ""
        src_name, src_version = name, version
        if source:
            if " (" in source and source.endswith(")"):
                src_name, src_version = source[:-1].split(" (", 1)
            else:
                src_name = source
        out.append(Package(name, version, src_name, src_version))
    return out


def parse_rpm(lines: list[str]) -> list[Package]:
    out = []
    for line in lines:
        cols = line.split("\t")
        if len(cols) < 2 or cols[0].startswith("gpg-pubkey"):
            continue
        name, version = cols[0], cols[1]
        src_name, src_version = name, version
        srpm = cols[2].strip() if len(cols) > 2 else ""
        if srpm.endswith(".src.rpm"):
            parts = srpm[: -len(".src.rpm")].rsplit("-", 2)
            if len(parts) == 3:
                src_name, src_version = parts[0], f"{parts[1]}-{parts[2]}"
        out.append(Package(name, version, src_name, src_version))
    return out


def parse_apk(lines: list[str]) -> list[Package]:
    """`apk list -I`: "musl-1.2.5-r0 x86_64 {musl} (MIT) [installed]". The version is always the
    last two '-'-separated fields of the first token (names may contain '-')."""
    out = []
    for line in lines:
        tokens = line.split()
        if not tokens:
            continue
        parts = tokens[0].rsplit("-", 2)
        if len(parts) != 3:
            continue
        name, version = parts[0], f"{parts[1]}-{parts[2]}"
        origin = next((t[1:-1] for t in tokens[1:] if t.startswith("{") and t.endswith("}")), name)
        out.append(Package(name, version, origin, version))
    return out


_PARSERS = {"dpkg": parse_dpkg, "rpm": parse_rpm, "apk": parse_apk}


def parse_inventory(output: str) -> Inventory:
    if MARKER not in output:
        raise CollectError(f"unexpected output: {output.strip()[:200]!r}")
    os_release, rest = output.split(MARKER, 1)
    lines = rest.strip("\n").splitlines()
    manager = lines[0].strip() if lines else "none"
    if manager not in _PARSERS:
        raise CollectError("no supported package manager found (dpkg, rpm, apk)")
    os_id, os_version = parse_os_release(os_release)
    packages = _PARSERS[manager](lines[1:])
    if not packages:
        raise CollectError(f"{manager} returned no packages")
    return Inventory(os_id, os_version, osv_ecosystem(os_id, os_version), manager, packages)
