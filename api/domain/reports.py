"""HTML bodies for the readiness report and the Statement of Applicability (#29).

Both are handed to the existing renderers (`render.render_pdf`, `docx_export.render_docx`) as
`content_format="HTML"`, so they get the organisation's letterhead and the same sanitiser as any
document. Everything interpolated is escaped here; only the tags the sanitiser allows are used
(no `<thead>`, `<span>` or classes), so what the renderer receives is what this module wrote.
"""

from __future__ import annotations

from html import escape

STATE_LABEL = {"covered": "Covered", "stale": "No current proof", "uncovered": "Not mapped"}
STALE_REASON_LABEL = {"evidence": "Evidence missing or expired",
                      "failing_test": "Automated test failing"}
FRESHNESS_LABEL = {"valid": "Current", "expiring": "Expiring soon", "expired": "Expired",
                   "no_expiry": "No expiry date", "none": "No evidence"}
TEMPLATE_STATUS_LABEL = {"in_use": "in use", "draft": "draft started", "missing": "missing"}
IMPLEMENTATION_LABEL = {"NOT_STARTED": "Not started", "PLANNED": "Planned",
                        "PARTIAL": "Partially implemented", "IMPLEMENTED": "Implemented"}
REASON_LABEL = {"by_risk_assessment": "Risk assessment", "by_legal_requirement": "Legal",
                "by_contractual_obligation": "Contract",
                "by_business_requirement": "Business"}


def _row(cells: list[str], header: bool = False) -> str:
    tag = "th" if header else "td"
    return "<tr>" + "".join(f"<{tag}>{c}</{tag}>" for c in cells) + "</tr>"


def _table(head: list[str], rows: list[list[str]]) -> str:
    return ("<table><tbody>" + _row([escape(h) for h in head], header=True)
            + "".join(_row(r) for r in rows) + "</tbody></table>")


def _pct(n: int, total: int) -> str:
    return f"{round(100 * n / total)}%" if total else "0%"


def readiness_html(framework: dict, data: dict, generated_on: str) -> str:
    s, total = data["summary"], data["total"]
    parts = [
        f"<p>Framework: <strong>{escape(framework['name'])}</strong> "
        f"({escape(framework['code'])}{' · ' + escape(framework['version']) if framework.get('version') else ''}). "
        f"Generated {escape(generated_on)}.</p>",
        "<p>Per clause: is an applicable control mapped, and is the evidence behind it still "
        "current? <strong>Covered</strong> means mapped and backed by evidence that has not "
        "expired; <strong>No current proof</strong> means mapped but the evidence is missing or "
        "expired, or every mapped control's automated tests are failing; <strong>Not mapped</strong> "
        "means no applicable control answers the clause.</p>",
        "<h2>Summary</h2>",
        _table(["Clauses", "Covered", "No current proof", "Not mapped"],
               [[str(total), f"{s['covered']} ({_pct(s['covered'], total)})",
                 str(s["stale"]), str(s["uncovered"])]]),
        "<h2>Clauses</h2>",
    ]
    rows = []
    for c in data["clauses"]:
        controls = ", ".join(escape(x["code"]) for x in c["controls"]) or "none"
        ev = c["evidence"]
        fresh = FRESHNESS_LABEL.get(ev["freshness"], ev["freshness"])
        if ev["latest_valid_until"]:
            fresh += f" (valid until {escape(ev['latest_valid_until'][:10])})"
        reason = STALE_REASON_LABEL.get(c.get("stale_reason") or "", "—")
        if c.get("stale_reason") == "failing_test" and c.get("failing_tests"):
            reason += ": " + ", ".join(escape(n) for n in c["failing_tests"])
        rows.append([escape(c["ref"]), escape(c["title"]), STATE_LABEL[c["state"]],
                     reason, controls, fresh])
    parts.append(_table(["Ref", "Clause", "State", "Reason", "Mapped controls", "Evidence"], rows))

    gaps = [(c, tpl) for c in data["clauses"] if c["state"] != "covered"
            for tpl in c["suggested_templates"] if tpl["status"] != "in_use"]
    parts.append("<h2>Suggested policy templates not yet published</h2>")
    if gaps:
        parts.append(_table(
            ["Ref", "Clause state", "Template", "Status"],
            [[escape(c["ref"]), STATE_LABEL[c["state"]], escape(tpl["title"]),
              TEMPLATE_STATUS_LABEL[tpl["status"]]] for c, tpl in gaps]))
    else:
        parts.append("<p>None: every template suggested for an open clause is already in use.</p>")
    return "".join(parts)


def soa_html(framework: dict, soa: dict, generated_on: str) -> str:
    s = soa["summary"]
    parts = [
        f"<p>Framework: <strong>{escape(framework['name'])}</strong> "
        f"({escape(framework['code'])}{' · ' + escape(framework['version']) if framework.get('version') else ''}). "
        f"Generated {escape(generated_on)}.</p>",
        "<p>For each clause: whether it applies to the organisation, why, how far it is "
        "implemented, and the reasons for including it (from the organisation's risks, legal "
        "and contractual obligations, and mapped controls).</p>",
        "<h2>Summary</h2>",
        _table(["Clauses", "Applicable", "Not applicable", "Implemented"],
               [[str(s["total"]), str(s["applicable"]), str(s["not_applicable"]),
                 str(s["implementation"].get("IMPLEMENTED", 0))]]),
    ]
    parts += _scope_section(soa.get("scope_profile"))
    parts.append("<h2>Statement</h2>")
    rows = []
    for c in soa["clauses"]:
        reasons = ", ".join(REASON_LABEL[k] for k in REASON_LABEL if c["reasons"].get(k)) or "—"
        impl = "—" if not c["applicable"] else IMPLEMENTATION_LABEL[c["implementation_status"]]
        if c["applicable"] and c["implementation_derived"]:
            impl += " (suggested)"
        rows.append([escape(c["ref"]), escape(c["title"]),
                     "Yes" if c["applicable"] else "No",
                     escape(c["justification"] or "") or "—", impl,
                     reasons if c["applicable"] else "—"])
    parts.append(_table(["Ref", "Clause", "Applicable", "Justification", "Implementation",
                         "Reason for inclusion"], rows))
    supported = [c for c in soa["clauses"] if c.get("documents")]   # [1.6.0 #87]
    if supported:
        parts.append("<h2>Supporting documents</h2>")
        parts.append(_table(["Ref", "Documents"], [
            [escape(c["ref"]), escape("; ".join(d["title"] for d in c["documents"]))]
            for c in supported]))
    return "".join(parts)


PREMISE_KIND_LABEL = {"OFFICE": "Office", "PLANT": "Plant", "DATA_CENTRE": "Data centre",
                      "WAREHOUSE": "Warehouse", "BRANCH": "Branch", "REMOTE_HUB": "Remote hub",
                      "OTHER": "Other"}


def _place(p: dict) -> str:
    return escape(", ".join(x for x in (p.get("city"), p.get("country")) if x) or "—")


def _scope_section(scope: dict | None) -> list[str]:
    """#86: the organisation's ISMS scope, before the clause table. Nothing when no scope profile
    has been saved, so an SoA exported before 1.6.0 reads the same."""
    if not scope:
        return []
    state = ("confirmed on " + escape(scope["confirmed_at"][:10])
             if scope["status"] == "CONFIRMED" and scope.get("confirmed_at") else "draft, not yet confirmed")
    parts = ["<h2>ISMS scope</h2>",
             f"<p>Scope profile revision {int(scope['revision_no'])} of "
             f"{escape(scope['revised_at'][:10])} ({state}).</p>"]
    if scope.get("scope_statement"):
        parts.append(f"<p><strong>Scope statement.</strong> {escape(scope['scope_statement'])}</p>")
    inside = scope.get("premises_in_scope") or []
    if inside:
        parts.append("<h3>Premises in scope</h3>")
        parts.append(_table(["Site", "Type", "Location", "IT operations"],
                            [[escape(p["name"]), PREMISE_KIND_LABEL.get(p["kind"], escape(p["kind"])),
                              _place(p), "Yes" if p.get("it_operations") else "No"] for p in inside]))
    outside = scope.get("premises_excluded") or []
    if outside:
        parts.append("<h3>Excluded premises</h3>")
        parts.append(_table(["Site", "Type", "Location", "Reason for exclusion"],
                            [[escape(p["name"]), PREMISE_KIND_LABEL.get(p["kind"], escape(p["kind"])),
                              _place(p), escape(p.get("exclusion_reason") or "—")] for p in outside]))
    if scope.get("exclusions_note"):
        parts.append(f"<p><strong>Exclusions.</strong> {escape(scope['exclusions_note'])}</p>")
    return parts
