"""Nessus connector (#70). Setup for admins: nessus.md next to this file.

`X-ApiKeys: accessKey=…; secretKey=…`, then for each recent completed scan:

    GET  /scans                                  list, newest first
    GET  /scans/{id}                             history → the latest completed run
    POST /scans/{id}/export?history_id=…         {"format": "nessus"} → file id
    GET  /scans/{id}/export/{file}/status        poll until "ready"
    GET  /scans/{id}/export/{file}/download      the .nessus (v2) XML

The export is parsed with the hardened parser in `vuln_bridge`, findings are deduplicated on
the #69 fingerprint (within a scan and across the scans of one sync), listed as connection
objects, summarised as evidence, and handed to Vulnerability Management (#69) when it is
installed (source `NESSUS_API`, external scan id = scan uuid, else `id:history_id`).

Caveat (in the setup steps too): Tenable does not officially support third-party API
automation of **Nessus Professional**; exports usually work but must be verified per version.
Nessus Manager and Tenable Security Center are the supported targets, and #69's file import is
the fallback.
"""

from __future__ import annotations

import datetime as dt
import time

from api.integrations import vuln_bridge
from api.integrations.base import BaseConnector, ConnectorError, SyncContext, TestResult
from api.integrations.http import parse_json
from api.integrations.registry import ConnectorType, EvidenceKey, Field
from api.integrations.vuln_bridge import MAX_XML_BYTES, ParsedVuln

DEFAULT_MAX_SCANS = 20
DEFAULT_POLL_TIMEOUT = 60
POLL_INTERVAL = 2.0
TOP_FINDINGS = 15
REPORT_MAX_FINDINGS = 5000
_DONE = {"completed", "imported"}
#: Patched by tests; the poll interval is real time otherwise. (Never patch `time.monotonic`
#: itself: httpx and loguru use it too.)
SLEEP = time.sleep
CLOCK = time.monotonic

TYPE = ConnectorType(
    key="nessus",
    display_name="Nessus",
    category="BYO_TOOL",
    description="Completed scans and their findings from Nessus Manager or Tenable Security "
                "Center, deduplicated, with scan reports filed as evidence.",
    modes=("EXTERNAL",),
    base_url_required=True,
    credential_fields=(
        Field("access_key", "Access key", type="password", required=True, secret=True),
        Field("secret_key", "Secret key", type="password", required=True, secret=True),
    ),
    config_fields=(
        Field("max_scans", "Scans per sync", type="number", default=DEFAULT_MAX_SCANS,
              help="The most recently finished scans to import each sync."),
        Field("export_poll_timeout_seconds", "Export timeout (seconds)", type="number",
              default=DEFAULT_POLL_TIMEOUT,
              help="How long to wait for Nessus to prepare each export."),
    ),
    evidence_keys=(
        EvidenceKey("nessus.scan_summary", "Nessus scans imported",
                    "The scans imported, when they ran, their targets and findings by severity.",
                    suggested_control_codes=("VP 1.a", "VP 2.a"), freshness_days=45),
        EvidenceKey("nessus.vulnerability_summary", "Nessus vulnerability summary",
                    "Deduplicated findings by severity and the most serious open findings.",
                    suggested_control_codes=("VP 1.a", "VP 2.a"), freshness_days=45),
        EvidenceKey("nessus.scan_report", "Nessus scan report (latest)",
                    "The latest scan's normalised findings.",
                    suggested_control_codes=("VP 1.a", "VP 2.a"), freshness_days=45),
    ),
    object_types=("nessus.vuln_scan", "nessus.vulnerability"),
    emits_hosts=False,
    min_interval_minutes=60,
    default_interval_minutes=1440,
    setup_steps=(
        "Base URL is your Nessus server, e.g. https://nessus.example.com:8834.",
        "Create a user that can view the scans to import, sign in as it, and generate API "
        "keys (Settings → My Account → API Keys). Paste both keys below.",
        "Supported: Nessus Manager and Tenable Security Center. Tenable does not officially "
        "support API automation of Nessus Professional — export usually works but verify it "
        "with Save & test and a first sync; otherwise upload .nessus files in Vulnerability "
        "Management instead.",
        "Nessus uses a self-signed certificate by default: paste its CA (Settings → "
        "Certificates) as the custom CA rather than turning verification off.",
    ),
    docs_path="api/integrations/connectors/nessus.md",
)


def _int(value, default: int, *, lo: int = 1, hi: int = 1000) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _epoch(value) -> str | None:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    if n <= 0:
        return None
    return dt.datetime.fromtimestamp(n, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Connector(BaseConnector):
    def validate(self, *, config: dict, credentials: dict, creating: bool) -> list[str]:
        errs = []
        for name, hi in (("max_scans", 500), ("export_poll_timeout_seconds", 3600)):
            v = config.get(name)
            if v not in (None, "") and (not isinstance(v, int) or not 0 < v <= hi):
                errs.append(f"{name.replace('_', ' ')} must be between 1 and {hi}")
        return errs

    def _authenticate(self, ctx: SyncContext) -> None:
        access = (ctx.credentials.get("access_key") or "").strip()
        secret = (ctx.credentials.get("secret_key") or "").strip()
        if not access or not secret:
            raise ConnectorError("CONFIG", "both Nessus API keys are required")
        ctx.http.headers["X-ApiKeys"] = f"accessKey={access}; secretKey={secret}"
        ctx.http.headers["Accept"] = "application/json"

    def _json(self, ctx: SyncContext, method: str, path: str, **kw):
        resp = ctx.http.request(method, path, ok=(401, 403), **kw)
        if resp.status_code in (401, 403):
            raise ConnectorError("AUTH", "Nessus rejected the API keys"
                                 + (" (or they cannot see this scan)" if resp.status_code == 403 else ""),
                                 http_status=resp.status_code, endpoint=_template(path))
        data = parse_json(resp)
        if not isinstance(data, dict):
            raise ConnectorError("PARSE", f"unexpected response from {_template(path)}",
                                 endpoint=_template(path))
        return data

    # ── test ────────────────────────────────────────────────────────────────────────────

    def test(self, ctx: SyncContext) -> TestResult:
        self._authenticate(ctx)
        props = self._json(ctx, "GET", "/server/properties")
        kind = str(props.get("nessus_type") or props.get("nessus_ui_build") or "Nessus")
        version = str(props.get("server_version") or props.get("nessus_ui_version") or "unknown")
        note = ""
        if "professional" in kind.lower():
            note = " — Nessus Professional: API export is not officially supported by Tenable; " \
                   "verify with a first sync"
        return TestResult(True, f"Connected to {kind} {version}{note}",
                          {"nessus_type": kind, "server_version": version})

    # ── sync ────────────────────────────────────────────────────────────────────────────

    def sync(self, ctx: SyncContext) -> None:
        self._authenticate(ctx)
        max_scans = _int(ctx.config.get("max_scans"), DEFAULT_MAX_SCANS, hi=500)
        poll_timeout = _int(ctx.config.get("export_poll_timeout_seconds"), DEFAULT_POLL_TIMEOUT,
                            hi=3600)
        listing = self._json(ctx, "GET", "/scans")
        trash = {f.get("id") for f in listing.get("folders") or []
                 if isinstance(f, dict) and f.get("type") == "trash"}
        scans = [s for s in listing.get("scans") or []
                 if isinstance(s, dict) and str(s.get("status") or "").lower() in _DONE
                 and s.get("folder_id") not in trash and s.get("id") is not None]
        scans.sort(key=lambda s: (-(int(s.get("last_modification_date") or 0)), int(s["id"])))
        scans = scans[:max_scans]

        imported: list[dict] = []
        all_items: list[ParsedVuln] = []
        latest: tuple[dict, list[ParsedVuln]] | None = None
        for s in scans:
            try:
                record, items = self._scan(ctx, s, poll_timeout)
            except ConnectorError as e:
                if e.kind in ("AUTH", "RATE_LIMIT"):
                    raise
                ctx.error(e.kind, f"scan {s.get('name')!r}: {e.message}",
                          http_status=e.http_status, endpoint=e.endpoint)
                continue
            if record is None:
                continue
            imported.append(record)
            all_items.extend(items)
            if latest is None or (record["scan_date"] or "") > (latest[0]["scan_date"] or ""):
                latest = (record, items)
            ctx.emit_object("nessus.vuln_scan", record["external_scan_id"], record,
                            display_name=record["name"])
            vuln_bridge.ingest_from_connector(
                ctx, source="NESSUS_API", external_scan_id=record["external_scan_id"],
                scan_name=record["name"], scan_date=record["scan_date"] or "1970-01-01",
                items=items)

        if not imported and scans:
            raise ConnectorError("HTTP", "none of the completed scans could be exported")

        deduped = vuln_bridge.dedupe(all_items)
        for v in deduped:
            ctx.emit_object("nessus.vulnerability", v.fingerprint, v.public(),
                            display_name=f"{v.title} · {v.host or v.ip_address or '?'}")
        counts = vuln_bridge.severity_counts(deduped)
        imported.sort(key=lambda r: (r["scan_date"] or "", r["external_scan_id"]), reverse=True)
        scan_rows = [{k: r[k] for k in ("external_scan_id", "name", "scan_date", "targets",
                                        "hosts", "findings", "by_severity")} for r in imported]
        ctx.emit_evidence("nessus.scan_summary", {"scans": scan_rows}, summary={
            "scans": len(scan_rows), "latest_scan": scan_rows[0]["scan_date"] if scan_rows else None,
            "recent": [{"name": r["name"], "scan_date": r["scan_date"], "findings": r["findings"]}
                       for r in scan_rows[:5]]}, source_ref="/scans")
        top = vuln_bridge.findings_digest(deduped)[:TOP_FINDINGS]
        hosts = len({v.ip_address or v.host for v in deduped})
        ctx.emit_evidence("nessus.vulnerability_summary", {
            "findings": len(deduped), "by_severity": counts, "hosts_affected": hosts,
            "top_findings": top}, summary={"findings": len(deduped), "by_severity": counts,
                                           "hosts_affected": hosts, "top_findings": top[:10]},
            source_ref="/scans/{id}/export")
        if latest is not None:
            record, items = latest
            report_items = vuln_bridge.dedupe(items)
            ctx.emit_evidence("nessus.scan_report", {
                "scan": {k: record[k] for k in ("external_scan_id", "name", "scan_date",
                                                "targets", "hosts", "policy")},
                "by_severity": vuln_bridge.severity_counts(report_items),
                "truncated": len(report_items) > REPORT_MAX_FINDINGS,
                "findings": [v.public() for v in report_items[:REPORT_MAX_FINDINGS]],
            }, summary={"scan": record["name"], "scan_date": record["scan_date"],
                        "findings": len(report_items),
                        "by_severity": vuln_bridge.severity_counts(report_items)},
                source_ref=f"/scans/{record['scan_id']}/export")

    def _scan(self, ctx: SyncContext, s: dict, poll_timeout: int):
        sid = int(s["id"])
        detail = self._json(ctx, "GET", f"/scans/{sid}")
        info = detail.get("info") or {}
        history = [h for h in detail.get("history") or [] if isinstance(h, dict)
                   and str(h.get("status") or "").lower() in _DONE]
        history.sort(key=lambda h: (int(h.get("last_modification_date") or 0),
                                    int(h.get("history_id") or 0)), reverse=True)
        run = history[0] if history else None
        params = {"history_id": run["history_id"]} if run and run.get("history_id") else None
        export = self._json(ctx, "POST", f"/scans/{sid}/export", params=params,
                            json={"format": "nessus"})
        file_id = export.get("file")
        if file_id is None:
            raise ConnectorError("PARSE", "Nessus did not return an export file id",
                                 endpoint="/scans/{id}/export")
        deadline = CLOCK() + poll_timeout
        while True:
            status = self._json(ctx, "GET", f"/scans/{sid}/export/{file_id}/status")
            state = str(status.get("status") or "").lower()
            if state == "ready":
                break
            if state in ("error", "failed"):
                raise ConnectorError("HTTP", "Nessus failed to prepare the export",
                                     endpoint="/scans/{id}/export/{file}/status")
            if CLOCK() >= deadline:
                raise ConnectorError("TIMEOUT", f"the export was not ready after {poll_timeout} s",
                                     endpoint="/scans/{id}/export/{file}/status")
            SLEEP(POLL_INTERVAL)
        resp = ctx.http.request("GET", f"/scans/{sid}/export/{file_id}/download",
                                ok=(401, 403), headers={"Accept": "application/xml"})
        if resp.status_code in (401, 403):
            raise ConnectorError("AUTH", "Nessus refused the export download",
                                 http_status=resp.status_code,
                                 endpoint="/scans/{id}/export/{file}/download")
        length = resp.headers.get("content-length")
        if (length and length.isdigit() and int(length) > MAX_XML_BYTES) \
                or len(resp.content) > MAX_XML_BYTES:
            raise ConnectorError("PARSE", "the export is larger than "
                                          f"{MAX_XML_BYTES // (1024 * 1024)} MB — import it in "
                                          "Vulnerability Management instead",
                                 endpoint="/scans/{id}/export/{file}/download")
        items = vuln_bridge.parse_nessus_xml(resp.content)
        meta = vuln_bridge.nessus_report_meta(resp.content)
        items = vuln_bridge.dedupe(items)
        uuid_ = (run or {}).get("uuid") or info.get("uuid") or s.get("uuid")
        external = str(uuid_) if uuid_ else f"{sid}:{(run or {}).get('history_id') or 'latest'}"
        scan_date = _epoch(info.get("scan_end") or (run or {}).get("last_modification_date")
                           or s.get("last_modification_date"))
        record = {
            "external_scan_id": external, "scan_id": sid,
            "history_id": (run or {}).get("history_id"),
            "name": str(info.get("name") or s.get("name") or f"Scan {sid}"),
            "scan_date": scan_date, "targets": info.get("targets"),
            "policy": info.get("policy") or meta.get("report_name"),
            "hosts": meta.get("hosts") or info.get("hostcount"),
            "findings": len(items), "by_severity": vuln_bridge.severity_counts(items),
        }
        return record, items


def _template(path: str) -> str:
    parts = path.split("?")[0].split("/")
    return "/".join("{id}" if p.isdigit() else p for p in parts) or "/"
