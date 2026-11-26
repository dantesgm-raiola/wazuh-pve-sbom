#!/usr/bin/env python3
"""Builds dist/pve-sbom-node.pyz: the push node runner as one file for Proxmox nodes.

    python3 tools/build_node_runner.py [--output dist/pve-sbom-node.pyz]

The .pyz holds only the modules the node runner needs (NODE_RUNNER_MODULES), all standard library
only (tests/test_boundaries.py checks it), so it runs on the node's system python3 with nothing
installed:  python3 /usr/local/lib/pve-sbom/pve-sbom-node.pyz --help
"""
import argparse
import pathlib
import shutil
import sys
import tempfile
import zipapp

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
NODE_RUNNER_MODULES = [
    "pve_sbom/__init__.py",
    "pve_sbom/packages.py",
    "pve_sbom/timeutil.py",
    "pve_sbom/scanners/__init__.py",
    "pve_sbom/scanners/report.py",
    "pve_sbom/scanners/collect.py",
    "pve_sbom/scanners/push/__init__.py",
    "pve_sbom/scanners/push/records.py",
    "pve_sbom/scanners/push/node.py",
]
MAIN = "import sys\nfrom pve_sbom.scanners.push.node import main\nsys.exit(main())\n"


def build(output: pathlib.Path) -> pathlib.Path:
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        for rel in NODE_RUNNER_MODULES:
            (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(SRC / rel, tmp / rel)
        (tmp / "__main__.py").write_text(MAIN)
        output.parent.mkdir(parents=True, exist_ok=True)
        zipapp.create_archive(tmp, output, interpreter="/usr/bin/env python3", compressed=True)
    return output


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--output", type=pathlib.Path, default=ROOT / "dist" / "pve-sbom-node.pyz")
    out = build(p.parse_args().output)
    print(f"{out} ({out.stat().st_size} bytes)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
