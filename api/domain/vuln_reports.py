"""Native exports of the vulnerability register (#69): CSV, XLSX, the SLA report PDF and the
per-scan report PDF. Everything an auditor asks for comes out of AuditRail itself, letterheaded
with the organisation's branding; no third-party scanner report is ever needed.

#95: "Severity" is always the effective grade (in context); each export also shows the scanner's
own grade and the rule (or the person) that changed it."""

from __future__ import annotations

import csv
import io

from sqlalchemy import func, select

from api.core.database import t
from api.domain import vulnerabilities as vm

EXPORT_COLUMNS = ["Severity", "Scanner severity", "Severity rule", "Severity reason", "Title",
                  "Status", "CVE", "CVSS", "Host", "IP", "Port", "Protocol",
                  "URL", "Asset", "Owner", "SLA due", "SLA status", "Source", "Rule",
                  "First seen", "Last seen", "Times seen", "Reopened", "Closed reason",
                  "Accepted until", "Remediation"]
SLA_LABEL = {"overdue": "Overdue", "due_soon": "Due soon", "ok": "Within SLA", "none": "No SLA",
             "closed": "—"}


def graded_by(r: dict) -> str:
    """Who set the effective grade: the rule's name, "Manual", or "" for the scanner's own."""
    src = r.get("severity_source")
    if src == "MANUAL":
        return "Manual"
    if src == "RULE":
        return r.get("severity_rule_name") or "(deleted rule)"
    return ""


def export_row(r: dict) -> dict:
    return {
        "Severity": r["severity"], "Scanner severity": r.get("scanner_severity") or r["severity"],
        "Severity rule": graded_by(r), "Severity reason": (r.get("severity_reason") or "")[:1000],
        "Title": r["title"], "Status": r["status"],
        "CVE": " ".join(r.get("cve_ids") or []),
        "CVSS": "" if r.get("cvss_score") is None else f"{float(r['cvss_score']):.1f}",
        "Host": r.get("host") or "", "IP": r.get("ip_address") or "",
        "Port": "" if r.get("port") is None else str(r["port"]), "Protocol": r.get("protocol") or "",
        "URL": r.get("url") or "", "Asset": r.get("asset_name") or "",
        "Owner": r.get("owner_name") or "", "SLA due": (r.get("sla_due_at") or "")[:10],
        "SLA status": SLA_LABEL.get(r.get("sla_state") or "", ""),
        "Source": r.get("rule_source") or "", "Rule": r.get("rule_id") or "",
        "First seen": (r.get("first_seen_at") or "")[:10],
        "Last seen": (r.get("last_seen_at") or "")[:10], "Times seen": str(r.get("times_seen") or 0),
        "Reopened": str(r.get("reopened_count") or 0), "Closed reason": r.get("closed_reason") or "",
        "Accepted until": (r.get("accepted_until") or "")[:10],
        "Remediation": (r.get("remediation") or "")[:2000],
    }


def _cell(v: str) -> str:
    # A cell starting with one of these is run as a formula by Excel (CSV injection).
    return "'" + v if v and v[0] in "=+-@\t\r" else v


def to_csv(rows: list[dict]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(EXPORT_COLUMNS)
    for r in rows:
        e = export_row(r)
        w.writerow([_cell(e[c]) for c in EXPORT_COLUMNS])
    return buf.getvalue().encode("utf-8-sig")


def to_xlsx(rows: list[dict], *, summary: dict) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill
    wb = Workbook()
    ws = wb.active
    ws.title = "Vulnerabilities"
    ws.append(EXPORT_COLUMNS)
    for c in ws[1]:
        c.font = Font(bold=True)
        c.fill = PatternFill("solid", fgColor="E8EEF6")
    for r in rows:
        e = export_row(r)
        ws.append([_cell(e[c]) for c in EXPORT_COLUMNS])
    ws.freeze_panes = "A2"
    for col, width in zip("ABCDEFGHIJK", (10, 10, 30, 40, 60, 20, 22, 7, 28, 16, 7)):
        ws.column_dimensions[col].width = width
    s = wb.create_sheet("Summary")
    s.append(["Severity", "Open", "Past SLA"])
    for c in s[1]:
        c.font = Font(bold=True)
    for sev in vm.SEVERITIES:
        s.append([sev, summary[sev]["open"], summary[sev]["overdue"]])
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def _md(v) -> str:
    return (str(v) if v is not None else "").replace("\\", "\\\\").replace("|", "\\|") \
        .replace("\n", " ").strip() or "—"


def _pdf(conn, tenant_id: str, title: str, body: list[str], version_label: str) -> bytes:
    from api.rendering import branding, render
    lh = branding.letterhead(conn, tenant_id)
    pdf, _engine = render.render_pdf(
        title=title, body_md="\n".join(body), classification="CONFIDENTIAL",
        version_label=version_label, status="REPORT", org=lh["org"],
        logo_data_uri=lh["logo_data_uri"], logo_w=lh["width"], logo_h=lh["height"])
    return pdf


def sla_report_pdf(conn, tenant_id: str, rows: list[dict], policy: dict, today: str) -> bytes:
    open_rows = [r for r in rows if r["status"] in vm.OPEN_STATUSES]
    late = [r for r in open_rows if r.get("sla_state") == "overdue"]
    soon = [r for r in open_rows if r.get("sla_state") == "due_soon"]
    counts = vm.open_counts(conn, tenant_id, today)
    body = [f"Generated {today}. {len(open_rows)} open vulnerabilit{'y' if len(open_rows) == 1 else 'ies'} "
            f"in this view; {len(late)} past their SLA, {len(soon)} due within 7 days.", "",
            "## SLA policy", "", "| Severity | Days to remediate | Open | Past SLA |", "|---|---|---|---|"]
    for sev in vm.SEVERITIES:
        d = policy[sev]["days"]
        body.append(f"| {sev} | {d if d else 'No SLA'}{' (custom)' if policy[sev]['overridden'] else ''} | "
                    f"{counts[sev]['open']} | {counts[sev]['overdue']} |")
    for heading, subset in (("Past SLA", late), ("Due within 7 days", soon)):
        body += ["", f"## {heading}", ""]
        if not subset:
            body.append("None.")
            continue
        body += ["| Severity | Scanner | Graded by | Title | Host | Owner | SLA due | Status |",
                 "|---|---|---|---|---|---|---|---|"]
        for r in sorted(subset, key=lambda x: (x.get("sla_due_at") or "", vm.SEVERITY_RANK[x["severity"]])):
            where = r.get("host") or r.get("ip_address") or ""
            if r.get("port"):
                where += f":{r['port']}"
            body.append(f"| {r['severity']} | {_md(r.get('scanner_severity') or r['severity'])} | "
                        f"{_md(graded_by(r) or 'Scanner')} | {_md(r['title'])} | {_md(where)} | "
                        f"{_md(r.get('owner_name'))} | "
                        f"{_md((r.get('sla_due_at') or '')[:10])} | {_md(r['status'])} |")
    body += _adjusted_section(open_rows)
    accepted = [r for r in rows if r["status"] == "RISK_ACCEPTED"]
    body += ["", "## Accepted risks", ""]
    if accepted:
        body += ["| Severity | Title | Accepted until | Reason |", "|---|---|---|---|"]
        for r in accepted:
            body.append(f"| {r['severity']} | {_md(r['title'])} | {_md((r.get('accepted_until') or '')[:10])} | "
                        f"{_md(r.get('accept_reason'))} |")
    else:
        body.append("None.")
    return _pdf(conn, tenant_id, "Vulnerability SLA report", body, today)


def _adjusted_section(rows: list[dict]) -> list[str]:
    """The findings whose effective grade is not the scanner's, and why (#95)."""
    moved = [r for r in rows if (r.get("severity_source") or "SCANNER") != "SCANNER"
             and (r.get("scanner_severity") or r["severity"]) != r["severity"]]
    out = ["", "## Severity adjusted in context", ""]
    if not moved:
        return out + ["None: every grade in this view is the scanner's own."]
    out += [f"{len(moved)} finding{'' if len(moved) == 1 else 's'} graded differently from the scanner, "
            "by an AuditRail severity rule or by hand.", "",
            "| Severity | Scanner | Graded by | Title | Host | Reason |", "|---|---|---|---|---|---|"]
    for r in sorted(moved, key=lambda x: (vm.SEVERITY_RANK[x["severity"]], x.get("title") or "")):
        where = r.get("host") or r.get("ip_address") or ""
        if r.get("port"):
            where += f":{r['port']}"
        out.append(f"| {r['severity']} | {_md(r.get('scanner_severity'))} | {_md(graded_by(r))} | "
                   f"{_md(r['title'])} | {_md(where)} | {_md((r.get('severity_reason') or '')[:400])} |")
    return out


def _scope_tested(scan: dict) -> list[str]:
    """#93: exactly what a bundled scan looked for, so an auditor need not ask."""
    if scan.get("source") != "BUNDLED_VAPT" or not scan.get("profile"):
        return []
    from api.domain import vapt
    out = ["", "## Scope tested", ""]
    scope = scan.get("scope") or {}
    if scan["profile"] != "CUSTOM":
        out.append(f"Preset profile **{scan['profile']}**: {_md(vapt.PROFILES.get(scan['profile']))}")
        return out
    out.append("Custom selection of Nuclei templates: every template carrying a listed tag or in "
               "a listed category (limited to the listed severities, if any), plus each template "
               "listed by id. Code, headless and intrusive, DoS, fuzzing and brute-force templates "
               "are excluded by design and never run.")
    out.append("")
    for key, label in (("tags", "Tags"), ("categories", "Categories"),
                       ("severities", "Severities"), ("template_ids", "Templates by id")):
        vals = scope.get(key) or []
        out.append(f"- **{label}** ({len(vals)}): {_md(', '.join(vals)) if vals else 'none'}")
    out.append(f"- **Template index version**: {_md(scope.get('index_version') or 'not reported')}")
    count = scope.get("resolved_count")
    out.append(f"- **Templates resolved**: {_md(count if count is not None else 'not reported')}")
    if scan.get("scope_digest"):
        out.append(f"- **Selection digest** (sha256): {_md(scan['scope_digest'])}")
    return out


def scan_report_pdf(conn, tenant_id: str, scan: dict) -> bytes:
    v, occ, rl = t("vulnerabilities"), t("vulnerability_occurrences"), t("vuln_severity_rules")
    # #95: the grade that applied at this scan (occ.adjusted_severity, recorded at ingest) beside
    # the scanner's (occ.severity). A sighting from before 1.6.0 has no adjusted grade: the
    # scanner's stood then.
    rows = [dict(r) for r in conn.execute(
        select(v.c.title, v.c.host, v.c.ip_address, v.c.port, v.c.protocol, v.c.status,
               v.c.cve_ids, v.c.remediation, occ.c.severity.label("scanner_severity"),
               func.coalesce(occ.c.adjusted_severity, occ.c.severity).label("severity"),
               occ.c.severity_reason, occ.c.severity_rule_id, occ.c.cvss_score,
               rl.c.name.label("severity_rule_name"))
        .join(occ, (occ.c.vulnerability_id == v.c.id) & (occ.c.tenant_id == v.c.tenant_id))
        .outerjoin(rl, (rl.c.id == occ.c.severity_rule_id) & (rl.c.tenant_id == occ.c.tenant_id))
        .where(occ.c.scan_id == scan["id"], occ.c.tenant_id == tenant_id)).mappings()]
    for r in rows:
        if r["severity"] != r["scanner_severity"]:
            r["severity_source"] = "RULE" if r["severity_rule_id"] else "MANUAL"
    rows.sort(key=lambda r: (vm.SEVERITY_RANK[r["severity"]], r["host"] or r["ip_address"] or "", r["title"]))
    counts = scan.get("counts") or {}
    by_sev = counts.get("by_severity") or {}
    tv = scan.get("tool_versions") or {}
    body = [f"Scan **{_md(scan['name'])}** · source {scan['source']}"
            + (f" · profile {scan['profile']}" if scan.get("profile") else "")
            + f" · status {scan['status']} · scan date {(scan.get('scan_date') or '')[:10]}.", "",
            "| Findings | New | Seen again | Reopened | Closed (no longer detected) |",
            "|---|---|---|---|---|",
            f"| {counts.get('distinct', len(rows))} | {counts.get('new', 0)} | {counts.get('seen_again', 0)} | "
            f"{counts.get('reopened', 0)} | {counts.get('closed', 0)} |", "",
            "| Grade | " + " | ".join(vm.SEVERITIES) + " |", "|" + "---|" * (len(vm.SEVERITIES) + 1),
            "| In context | " + " | ".join(str(by_sev.get(s, 0)) for s in vm.SEVERITIES) + " |"]
    by_scanner = counts.get("by_scanner_severity")
    if by_scanner is not None:
        body.append("| Scanner | " + " | ".join(str(by_scanner.get(s, 0)) for s in vm.SEVERITIES) + " |")
    body += _scope_tested(scan)
    if tv:
        body += ["", "## Scanner", ""]
        for k in sorted(tv):
            body.append(f"- **{_md(k)}**: {_md(tv[k] if not isinstance(tv[k], dict) else ', '.join(f'{a} {b}' for a, b in sorted(tv[k].items())))}")
    if scan.get("covered_hosts"):
        hosts = scan["covered_hosts"]
        body += ["", f"Hosts covered ({len(hosts)}): " + _md(", ".join(hosts[:200]))]
    body += ["", "## Findings", ""]
    if not rows:
        body.append("No findings.")
    else:
        body += ["Severity is the grade in context (AuditRail's severity rules); Scanner is the "
                 "scanner's own.", "",
                 "| Severity | Scanner | CVSS | Title | Host | CVE | Status |",
                 "|---|---|---|---|---|---|---|"]
        for r in rows:
            where = r["host"] or r["ip_address"] or ""
            if r["port"]:
                where += f":{r['port']}/{r['protocol'] or ''}"
            body.append(f"| {r['severity']} | {r['scanner_severity']} | "
                        f"{'' if r['cvss_score'] is None else float(r['cvss_score'])} | "
                        f"{_md(r['title'])} | {_md(where)} | {_md(' '.join(r['cve_ids'] or []))} | {r['status']} |")
        body += _adjusted_section(rows)
    return _pdf(conn, tenant_id, f"Vulnerability scan report — {scan['name']}", body,
                (scan.get("scan_date") or "")[:10])
