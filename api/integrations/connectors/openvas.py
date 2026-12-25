"""OpenVAS / Greenbone (GVM) connector (#70). Setup for admins: openvas.md next to this file.

There is no REST API: gvmd speaks GMP, XML over TLS (default port 9390), which has to be
enabled on gvmd (Greenbone Community containers listen on a Unix socket only by default). The
client is `api/integrations/gmp.py`, written in-house because `python-gvm` is GPL-3.0.

Each sync: `get_tasks` → the most recent finished reports → `get_reports` (XML format) →
`vuln_bridge.parse_openvas_element` → dedupe on the #69 fingerprint → connection objects,
evidence, and #69's register when installed (source `OPENVAS_API`, external scan id = the
report id). The connector has no base URL; host and port are settings.
"""

from __future__ import annotations

import datetime as dt

from api.integrations import gmp, vuln_bridge
from api.integrations.base import BaseConnector, ConnectorError, SyncContext, TestResult
from api.integrations.http import check_target
from api.integrations.registry import ConnectorType, EvidenceKey, Field
from api.integrations.vuln_bridge import ParsedVuln

DEFAULT_MAX_REPORTS = 20
TOP_FINDINGS = 15
REPORT_MAX_FINDINGS = 5000

TYPE = ConnectorType(
    key="openvas",
    display_name="OpenVAS (GVM)",
    category="BYO_TOOL",
    description="Finished scan reports and their findings from your own Greenbone / OpenVAS "
                "manager over GMP, deduplicated, with reports filed as evidence.",
    modes=("EXTERNAL",),
    base_url_required=False,
    credential_fields=(
        Field("username", "GMP username", required=True, placeholder="auditrail"),
        Field("password", "GMP password", type="password", required=True, secret=True),
    ),
    config_fields=(
        Field("gmp_host", "GMP host", required=True, placeholder="gvm.example.com",
              help="The gvmd host name or IP address, without https://."),
        Field("gmp_port", "GMP port", type="number", required=True, default=gmp.DEFAULT_PORT,
              help="gvmd's TLS listener; 9390 unless you changed it."),
        Field("max_reports", "Reports per sync", type="number", default=DEFAULT_MAX_REPORTS,
              help="The most recent finished task reports to import each sync."),
    ),
    evidence_keys=(
        EvidenceKey("openvas.scan_summary", "OpenVAS scans imported",
                    "The reports imported, their tasks, scan times and findings by severity.",
                    suggested_control_codes=("VP 1.a", "VP 2.a"), freshness_days=45),
        EvidenceKey("openvas.vulnerability_summary", "OpenVAS vulnerability summary",
                    "Deduplicated findings by severity and the most serious open findings.",
                    suggested_control_codes=("VP 1.a", "VP 2.a"), freshness_days=45),
        EvidenceKey("openvas.scan_report", "OpenVAS scan report (latest)",
                    "The latest report's normalised findings.",
                    suggested_control_codes=("VP 1.a", "VP 2.a"), freshness_days=45),
    ),
    object_types=("openvas.vuln_scan", "openvas.vulnerability"),
    emits_hosts=False,
    min_interval_minutes=60,
    default_interval_minutes=1440,
    setup_steps=(
        "Enable gvmd's TCP listener: run gvmd with --listen=0.0.0.0 --port=9390 (Greenbone "
        "Community containers only listen on a Unix socket until you do).",
        "Create a GMP user with read access to the tasks and reports to import (the Observer "
        "role is enough).",
        "Enter the gvmd host and port. gvmd uses its own CA: paste it (cacert.pem) as the "
        "custom CA rather than turning verification off.",
        "AuditRail needs network access to that port. Nothing is ever started or changed on "
        "the scanner.",
    ),
    docs_path="api/integrations/connectors/openvas.md",
)


def _port(config: dict) -> int:
    try:
        return int(config.get("gmp_port") or gmp.DEFAULT_PORT)
    except (TypeError, ValueError):
        raise ConnectorError("CONFIG", "the GMP port must be a number") from None


def _iso(value: str | None) -> str | None:
    if not value:
        return None
    try:
        d = dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def client(ctx: SyncContext) -> gmp.GmpClient:
    cfg = ctx.config
    host = str(cfg.get("gmp_host") or "").strip()
    if not host:
        raise ConnectorError("CONFIG", "the GMP host is required")
    return gmp.GmpClient(host, _port(cfg), mode=ctx.connector.get("mode") or "EXTERNAL",
                         verify_tls=cfg.get("verify_tls", True) is not False,
                         ca_pem=cfg.get("ca_pem"))


class Connector(BaseConnector):
    def validate(self, *, config: dict, credentials: dict, creating: bool) -> list[str]:
        errs = []
        host = str(config.get("gmp_host") or "").strip()
        port = config.get("gmp_port")
        if port not in (None, "") and (not isinstance(port, int) or not 0 < port <= 65535):
            errs.append("the GMP port must be between 1 and 65535")
        if host:
            if any(c in host for c in "/?#@ ") or "://" in host:
                errs.append("the GMP host must be a host name or IP address, without a scheme or path")
            elif not errs:
                try:
                    check_target(gmp._target_url(host, int(port or gmp.DEFAULT_PORT)),
                                 mode="EXTERNAL")
                except ConnectorError as e:
                    errs.append(f"GMP host: {e.message}")
        mr = config.get("max_reports")
        if mr not in (None, "") and (not isinstance(mr, int) or not 0 < mr <= 500):
            errs.append("reports per sync must be between 1 and 500")
        return errs

    def _login(self, ctx: SyncContext, c: gmp.GmpClient) -> dict:
        user = (ctx.credentials.get("username") or "").strip()
        pw = ctx.credentials.get("password") or ""
        try:
            return c.authenticate(user, pw)
        except ConnectorError as e:
            if e.kind == "AUTH":
                raise ConnectorError("AUTH", "gvmd rejected the GMP username or password",
                                     http_status=e.http_status, endpoint="authenticate") from None
            raise

    def test(self, ctx: SyncContext) -> TestResult:
        with client(ctx) as c:
            version = c.get_version()
            who = self._login(ctx, c)
            tasks = c.get_tasks(rows=1000)
        return TestResult(True, f"Connected to gvmd (GMP {version}) as "
                                f"{who.get('role') or 'a user'}; {len(tasks)} tasks visible",
                          {"gmp_version": version, "role": who.get("role"), "tasks": len(tasks)})

    def sync(self, ctx: SyncContext) -> None:
        try:
            max_reports = max(1, min(500, int(ctx.config.get("max_reports") or DEFAULT_MAX_REPORTS)))
        except (TypeError, ValueError):
            max_reports = DEFAULT_MAX_REPORTS
        imported: list[dict] = []
        all_items: list[ParsedVuln] = []
        latest: tuple[dict, list[ParsedVuln]] | None = None
        with client(ctx) as c:
            version = c.get_version()
            self._login(ctx, c)
            # A running task's last_report is its previous finished run, so it counts too.
            tasks = [t for t in c.get_tasks(rows=1000) if t["last_report_id"]]
            tasks.sort(key=lambda t: (t["last_report_time"] or "", t["id"]), reverse=True)
            for task in tasks[:max_reports]:
                try:
                    root = c.get_reports(report_id=task["last_report_id"])
                    items = vuln_bridge.dedupe(vuln_bridge.parse_openvas_element(root))
                    meta = vuln_bridge.openvas_report_meta(root)
                except ConnectorError as e:
                    if e.kind in ("AUTH", "TLS", "NETWORK"):
                        raise
                    ctx.error(e.kind, f"report of task {task['name']!r}: {e.message}",
                              http_status=e.http_status, endpoint=e.endpoint)
                    continue
                report_id = meta.get("report_id") or task["last_report_id"]
                record = {
                    "external_scan_id": report_id, "task_id": task["id"],
                    "name": task["name"] or meta.get("task_name") or report_id,
                    "target": task.get("target"),
                    "scan_date": _iso(meta.get("scan_end")) or _iso(task.get("last_report_time"))
                                 or _iso(meta.get("scan_start")),
                    "hosts": meta.get("hosts"), "findings": len(items),
                    "by_severity": vuln_bridge.severity_counts(items),
                }
                imported.append(record)
                all_items.extend(items)
                if latest is None or (record["scan_date"] or "") > (latest[0]["scan_date"] or ""):
                    latest = (record, items)
                ctx.emit_object("openvas.vuln_scan", report_id, record, display_name=record["name"])
                vuln_bridge.ingest_from_connector(
                    ctx, source="OPENVAS_API", external_scan_id=report_id,
                    scan_name=record["name"], scan_date=record["scan_date"] or "1970-01-01",
                    items=items)

        if tasks and not imported:
            raise ConnectorError("HTTP", "none of the task reports could be read")
        deduped = vuln_bridge.dedupe(all_items)
        for v in deduped:
            ctx.emit_object("openvas.vulnerability", v.fingerprint, v.public(),
                            display_name=f"{v.title} · {v.host or v.ip_address or '?'}")
        counts = vuln_bridge.severity_counts(deduped)
        imported.sort(key=lambda r: (r["scan_date"] or "", r["external_scan_id"]), reverse=True)
        scan_rows = [{k: r[k] for k in ("external_scan_id", "name", "target", "scan_date",
                                        "hosts", "findings", "by_severity")} for r in imported]
        ctx.emit_evidence("openvas.scan_summary", {"gmp_version": version, "scans": scan_rows},
                          summary={"scans": len(scan_rows),
                                   "latest_scan": scan_rows[0]["scan_date"] if scan_rows else None,
                                   "recent": [{"name": r["name"], "scan_date": r["scan_date"],
                                               "findings": r["findings"]} for r in scan_rows[:5]]},
                          source_ref="get_tasks")
        top = vuln_bridge.findings_digest(deduped)[:TOP_FINDINGS]
        hosts = len({v.ip_address or v.host for v in deduped})
        ctx.emit_evidence("openvas.vulnerability_summary", {
            "findings": len(deduped), "by_severity": counts, "hosts_affected": hosts,
            "top_findings": top}, summary={"findings": len(deduped), "by_severity": counts,
                                           "hosts_affected": hosts, "top_findings": top[:10]},
            source_ref="get_reports")
        if latest is not None:
            record, items = latest
            ctx.emit_evidence("openvas.scan_report", {
                "scan": {k: record[k] for k in ("external_scan_id", "task_id", "name", "target",
                                                "scan_date", "hosts")},
                "by_severity": vuln_bridge.severity_counts(items),
                "truncated": len(items) > REPORT_MAX_FINDINGS,
                "findings": [v.public() for v in items[:REPORT_MAX_FINDINGS]],
            }, summary={"scan": record["name"], "scan_date": record["scan_date"],
                        "findings": len(items), "by_severity": vuln_bridge.severity_counts(items)},
                source_ref=f"get_reports report_id={record['external_scan_id']}")
