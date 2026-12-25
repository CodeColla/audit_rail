# OpenVAS / Greenbone (GVM) connector (#70)

Imports the latest finished report of each scan task from your own Greenbone / OpenVAS
manager (gvmd) on a schedule (default: daily), deduplicates findings, and files scan summaries
and the latest report as evidence. Shown natively in AuditRail; nothing is ever started or
changed on the scanner.

## GMP, not REST

gvmd has no REST API. It speaks **GMP**: XML commands over a TLS socket (default port 9390).
AuditRail uses its own small GMP client (`api/integrations/gmp.py`) — `python-gvm` is
GPL-3.0 and is deliberately not used. Commands sent: `get_version`, `authenticate`,
`get_tasks`, `get_reports` (XML report format, overrides not applied).

gvmd must **listen on TCP**. Greenbone Community containers default to a Unix socket only;
start gvmd with `--listen=0.0.0.0 --port=9390` (or publish the socket through a TLS proxy).

## Security

- The GMP host passes the same SSRF guard as every other connector: with
  `INTEGRATIONS_ALLOW_PRIVATE_TARGETS=false`, a private, loopback or link-local host is refused
  when saved and before every connection, and the socket connects to the address that was
  vetted.
- TLS is verified by default. gvmd uses its own CA (`cacert.pem` under the GVM CA directory):
  paste it as the custom CA. *Skip certificate verification* works but is shown with a warning.
- Responses are size-capped (50 MB) and parsed with DTDs and entities refused.

## What it collects

| Evidence | Suggested controls |
|---|---|
| Scans imported (task, target, date, hosts, findings by severity) | VP 1.a, VP 2.a |
| Vulnerability summary (deduplicated findings by severity, top findings) | VP 1.a, VP 2.a |
| Latest scan report (normalised findings) | VP 1.a, VP 2.a |

Severity is banded from the result's CVSS score (≥ 9 critical, ≥ 7 high, ≥ 4 medium, > 0 low,
0 info), else from its `threat`; *Log* results are info, *False Positive* and *Debug* are
skipped. Findings are deduplicated on the Vulnerability Management fingerprint (host or IP,
port, protocol, NVT OID). Objects: `openvas.vuln_scan`, `openvas.vulnerability`. With #69
installed, each report is filed in its register (source `OPENVAS_API`, external scan id = the
report id).

## Setup

1. Enable gvmd's TCP listener (above) and make the port reachable from AuditRail.
2. Create a GMP user with read access to the tasks and reports (the *Observer* role).
3. In AuditRail: *Integrations → OpenVAS (GVM) → Connect*. GMP host (no `https://`), port,
   username and password, the CA under *TLS options*, **Save & test**. There is no base URL.

Settings: *Reports per sync* (default 20).
