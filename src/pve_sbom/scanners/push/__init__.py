"""Push: the node scans itself and ships the result as lines, instead of pve-sbom connecting in.

  node.py     runs on the Proxmox node (root, on a timer): the same collection as the ssh scanner
              (scanners.collect), run locally, appended as one complete run to an NDJSON file
  records.py  the line format, and assemble(): rebuilds the NodeReport from shipped lines and
              refuses an incomplete run

Moving the lines from the node to pve-sbom is someone else's job: whatever already ships lines
off the node, e.g. an agent's log collector. The scanner that reads them back is therefore
provided by an extension for that transport, and uses records.assemble().

Standard library only: node.py runs on the node's system python3 with nothing installed.
Build it as one file with tools/build_node_runner.py.
"""
