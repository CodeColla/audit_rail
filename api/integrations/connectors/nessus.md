# Nessus connector (#70)

Imports recently completed scans from Nessus on a schedule (default: daily), deduplicates
their findings, and files scan summaries and the latest scan report as evidence. Shown
natively in AuditRail; nothing is ever started, changed or deleted on Nessus.

## Supported products — read this first

Tenable does **not** officially support third-party API automation of **Nessus
Professional**. The export API usually works there, but it must be verified for your version
(Save & test, then a first sync). The supported targets are **Nessus Manager** and **Tenable
Security Center**. If the API is not available to you, upload `.nessus` files in
*Vulnerability Management → Imports* instead (#69).

## How it works

    GET  /server/properties                      (Test)
    GET  /scans                                  completed scans, newest first, trash excluded
    GET  /scans/{id}                             history → the latest completed run
    POST /scans/{id}/export?history_id=…         {"format": "nessus"}
    GET  /scans/{id}/export/{file}/status        polled until ready (Export timeout)
    GET  /scans/{id}/export/{file}/download      the .nessus v2 XML (max 50 MB)

Authentication is the `X-ApiKeys: accessKey=…; secretKey=…` header; both keys are stored
encrypted and never shown again.

The `.nessus` file is parsed with a hardened XML parser (no DTDs, no entities, no network, size
capped). Severity comes from the item's `severity` (0 info … 4 critical), else `risk_factor`;
CVSS v3 is preferred over v2. Findings are deduplicated on the same fingerprint Vulnerability
Management uses (host or IP, port, protocol, plugin ID), within a scan and across scans, so a
re-sync never duplicates anything.

## What it collects

| Evidence | Suggested controls |
|---|---|
| Scans imported (name, date, targets, hosts, findings by severity) | VP 1.a, VP 2.a |
| Vulnerability summary (deduplicated findings by severity, top findings) | VP 1.a, VP 2.a |
| Latest scan report (normalised findings) | VP 1.a, VP 2.a |

Objects: `nessus.vuln_scan`, `nessus.vulnerability`. When Vulnerability Management (#69) is
installed, each scan is also filed in its register (source `NESSUS_API`, external scan id =
the run's uuid, else `scan id:history id`), where SLAs, owners and retests live.

## Setup

1. Create a Nessus user that can view the scans to import.
2. Signed in as that user: *Settings → My Account → API Keys → Generate*.
3. Nessus ships a self-signed certificate: paste its CA (*Settings → Certificates*, or
   `/opt/nessus/com/nessus/CA/cacert.pem`) as the custom CA rather than skipping verification.
4. In AuditRail: *Integrations → Nessus → Connect*, Base URL `https://<host>:8834`, both keys,
   **Save & test**.

Settings: *Scans per sync* (default 20), *Export timeout* (default 60 s per scan).
