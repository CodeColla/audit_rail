"""The annual compliance calendar as a PDF (1.4.0 #67).

The body is HTML handed to the existing renderer (`render.render_pdf`, `content_format="HTML"`),
so it gets the organisation's letterhead and the same sanitiser as every document. Everything
interpolated is escaped here, and only tags the sanitiser keeps are used (no `<thead>`, no
classes) — the same rules as `api/domain/reports.py`.
"""

from __future__ import annotations

import calendar
from html import escape

from api.domain.compliance_calendar import STATUS_LABELS
from api.rendering import branding, render

_FILTER_LABELS = (("activity_type", "Type"), ("department", "Department"),
                  ("owner_name", "Owner"), ("status", "Status"))


def _row(cells: list[str], header: bool = False) -> str:
    tag = "th" if header else "td"
    return "<tr>" + "".join(f"<{tag}>{c}</{tag}>" for c in cells) + "</tr>"


def _table(head: list[str], rows: list[list[str]]) -> str:
    return ("<table><tbody>" + _row([escape(h) for h in head], header=True)
            + "".join(_row(r) for r in rows) + "</tbody></table>")


def _e(v) -> str:
    return escape(str(v)) if v not in (None, "") else "—"


def title_for(year: int) -> str:
    return f"Annual compliance calendar {year}"


def calendar_html(year: int, rows: list[dict], filters: dict, generated_on: str) -> str:
    active = [f"{label}: {escape(str(filters[key]))}" for key, label in _FILTER_LABELS
              if filters.get(key)]
    if filters.get("include_tasks"):
        active.append("tasks included")
    counts = {k: 0 for k in STATUS_LABELS}
    for r in rows:
        counts[r["effective_status"]] += 1
    parts = [
        f"<p>Calendar year <strong>{year}</strong>. Generated {escape(generated_on)}. "
        f"Filters: {'; '.join(active) if active else 'none'}.</p>",
        "<p>Every scheduled compliance activity in the year, month by month. "
        "<strong>Overdue</strong> means planned or in progress with its due date passed.</p>",
        "<h2>Summary</h2>",
        _table(["Scheduled", *STATUS_LABELS.values()],
               [[str(len(rows)), *(str(counts[k]) for k in STATUS_LABELS)]]),
    ]
    by_month: dict[int, list[dict]] = {m: [] for m in range(1, 13)}
    for r in rows:
        by_month[int(r["due_date"][5:7])].append(r)
    for month in range(1, 13):
        parts.append(f"<h2>{calendar.month_name[month]} {year}</h2>")
        items = by_month[month]
        if not items:
            parts.append("<p>Nothing scheduled.</p>")
            continue
        parts.append(_table(
            ["Due", "Activity", "Type", "Department", "Owner", "Recurrence", "Status"],
            [[_e(r["due_date"]), _e(r["title"]),
              _e(r["activity_type"] or ("Task" if r["read_only"] else None)),
              _e(r["department"]), _e(r["owner_name"]), _e(r["recurrence"]),
              escape(STATUS_LABELS[r["effective_status"]])] for r in items]))
    return "".join(parts)


def render_calendar_pdf(conn, tenant_id: str, year: int, rows: list[dict], filters: dict,
                        generated_on: str) -> bytes:
    brand = branding.letterhead(conn, tenant_id)
    pdf, _engine = render.render_pdf(
        title=title_for(year), body_md=calendar_html(year, rows, filters, generated_on),
        classification="INTERNAL", version_label=generated_on, status="REPORT",
        content_format="HTML", org=brand["org"], logo_data_uri=brand["logo_data_uri"],
        logo_w=brand["width"], logo_h=brand["height"])
    return pdf
