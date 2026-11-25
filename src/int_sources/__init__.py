"""int-sources: vulnerability intelligence feeds, fetched and interpreted.

Knows nothing about Proxmox, OpenSearch or where results end up: functions take plain values
and return plain records, so any collector can use them.

  - nvd       NVD CVE API 2.0: CVEs of one CPE product, as version-range catalog records
  - osv       OSV.dev: which advisories affect a (package, version, ecosystem), and what each
              one means for it (fixed version, severity, CVE id)
  - kev       CISA Known Exploited Vulnerabilities catalog
  - epss      FIRST EPSS daily exploitation-probability scores
  - versions  dpkg / apk / dotted-numeric version comparison
  - records   the catalog record shape the feeds produce
  - http      the HTTP session they share
"""

__version__ = "0.1.0"
