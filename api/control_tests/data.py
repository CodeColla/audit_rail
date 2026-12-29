"""Read helpers over what the integrations collected, shared by the catalogue packs (#37).

Every query filters on the tenant AND the source's usable connections, so a test never reads a
disconnected connection's leftovers or another organisation's rows (RLS would hide those too;
the explicit filter is the defence in depth the rest of the API keeps).
"""

from __future__ import annotations

import ipaddress

from sqlalchemy import and_, select

from api.control_tests.base import EvalContext
from api.control_tests.sources import USABLE
from api.core.database import t
from api.domain import host_kinds


def objects(ctx: EvalContext, object_type: str, external_id: str | None = None) -> list[dict]:
    co = t("connector_objects")
    stmt = (select(co.c.id, co.c.connector_id, co.c.external_id, co.c.display_name, co.c.payload,
                   co.c.last_seen_at)
            .where(co.c.tenant_id == ctx.tenant_id, co.c.connector_id.in_(ctx.connector_ids),
                   co.c.object_type == object_type, co.c.gone_at.is_(None)))
    if external_id is not None:
        stmt = stmt.where(co.c.external_id == external_id)
    return [dict(r) for r in ctx.conn.execute(
        stmt.order_by(co.c.display_name, co.c.external_id)).mappings()]


def current_objects(ctx: EvalContext, object_type: str, external_id: str | None = None) -> list[dict]:
    """`objects()`, narrowed to those re-emitted by their connection's latest finished sync.

    For point-in-time readings (a 24-hour alert count, the open-problem tally). A sync that could
    not refresh one of them (the Wazuh indexer down, a PARTIAL sync) leaves the old row in place,
    because gone-marking only covers object types the sync saw; judging today's control on that
    reading would report yesterday's numbers as current.
    """
    cs = t("connector_syncs")
    started: dict[str, str] = {}
    for cid in ctx.connector_ids:
        s = ctx.conn.execute(
            select(cs.c.started_at).where(cs.c.tenant_id == ctx.tenant_id, cs.c.connector_id == cid,
                                          cs.c.trigger != "TEST", cs.c.status != "RUNNING")
            .order_by(cs.c.started_at.desc()).limit(1)).scalar()
        if s:
            started[cid] = s[:19]
    return [o for o in objects(ctx, object_type, external_id)
            if o["connector_id"] in started and (o["last_seen_at"] or "")[:19] >= started[o["connector_id"]]]


def latest_summaries(ctx: EvalContext, evidence_key: str) -> list[dict]:
    """The newest snapshot summary of one evidence key, per connection."""
    es, snaps = t("evidence_sources"), t("connector_evidence_snapshots")
    out = []
    for src in ctx.conn.execute(select(es.c.evidence_id, es.c.connector_id, es.c.source_label)
                                .where(es.c.tenant_id == ctx.tenant_id,
                                       es.c.connector_id.in_(ctx.connector_ids),
                                       es.c.evidence_key == evidence_key)
                                .order_by(es.c.source_label)).mappings():
        summary = ctx.conn.execute(
            select(snaps.c.summary).where(and_(snaps.c.evidence_id == src["evidence_id"],
                                               snaps.c.tenant_id == ctx.tenant_id))
            .order_by(snaps.c.collected_at.desc()).limit(1)).scalar()
        out.append({**dict(src), "summary": summary or {}})
    return out


def hosts(ctx: EvalContext) -> list[dict]:
    """The source's hosts that still exist (not REMOVED)."""
    ih = t("integration_hosts")
    return [dict(r) for r in ctx.conn.execute(
        select(ih).where(ih.c.tenant_id == ctx.tenant_id, ih.c.connector_id.in_(ctx.connector_ids),
                         ih.c.status != "REMOVED")
        .order_by(ih.c.hostname, ih.c.external_id)).mappings()]


def host_checks(ctx: EvalContext, *, category: str | None = None,
                keys: tuple[str, ...] | None = None) -> list[dict]:
    """Check results joined to their (non-removed) host."""
    ih, hc = t("integration_hosts"), t("host_check_results")
    stmt = (select(hc.c.check_key, hc.c.check_name, hc.c.category, hc.c.result,
                   ih.c.id.label("host_id"), ih.c.hostname, ih.c.connector_id)
            .select_from(hc.join(ih, and_(ih.c.id == hc.c.host_id, ih.c.tenant_id == hc.c.tenant_id)))
            .where(hc.c.tenant_id == ctx.tenant_id, ih.c.connector_id.in_(ctx.connector_ids),
                   ih.c.status != "REMOVED"))
    if category:
        stmt = stmt.where(hc.c.category == category)
    if keys:
        stmt = stmt.where(hc.c.check_key.in_(keys))
    return [dict(r) for r in ctx.conn.execute(stmt.order_by(ih.c.hostname, hc.c.check_key)).mappings()]


def host_ref_label(h: dict) -> str:
    return h.get("hostname") or (h.get("ip_addresses") or [None])[0] or h.get("external_id") or h["id"]


# ── one server, many tools ──────────────────────────────────────────────────────────────

def _name_key(name: str | None) -> str | None:
    """`WEB-01.acme.local` and `web-01` are the same server; an IP is kept whole."""
    n = (name or "").strip().lower()
    if not n:
        return None
    try:
        ipaddress.ip_address(n)
        return n
    except ValueError:
        return n.split(".", 1)[0]


def server_inventory(conn, tenant_id: str) -> list[dict]:
    """Every SERVER any usable connection reports, merged across tools by short host name or a
    shared IP address: the denominator for "is every server covered by tool X". SERVER is the
    effective kind (#97): a person's Server / Workstation tag wins over the connector's guess.

    Returns `[{key, label, host_ids, connector_types, ips, members: [host rows]}]`.
    """
    ih, c = t("integration_hosts"), t("connectors")
    rows = [dict(r) for r in conn.execute(
        select(ih.c.id, ih.c.hostname, ih.c.ip_addresses, ih.c.status, ih.c.connector_id,
               ih.c.source_type, ih.c.external_id)
        .select_from(ih.join(c, and_(c.c.id == ih.c.connector_id, c.c.tenant_id == ih.c.tenant_id)))
        .where(ih.c.tenant_id == tenant_id, host_kinds.effective_col(ih) == "SERVER",
               ih.c.status != "REMOVED",
               c.c.status.in_(USABLE))
        .order_by(ih.c.hostname, ih.c.id)).mappings()]
    groups: list[dict] = []
    by_name: dict[str, dict] = {}
    by_ip: dict[str, dict] = {}
    for r in rows:
        key = _name_key(r["hostname"])
        ips = {i for i in (r["ip_addresses"] or []) if i and not i.startswith("127.")}
        g = (by_name.get(key) if key else None) or next((by_ip[i] for i in ips if i in by_ip), None)
        if g is None:
            g = {"key": key or (sorted(ips)[0] if ips else r["id"]),
                 "label": r["hostname"] or (sorted(ips)[0] if ips else r["external_id"]),
                 "members": [], "ips": set()}
            groups.append(g)
        g["members"].append(r)
        g["ips"] |= ips
        if key:
            by_name.setdefault(key, g)
        for i in ips:
            by_ip.setdefault(i, g)
    return groups


def coverage(conn, tenant_id: str, connector_ids: list[str]) -> tuple[list[dict], list[dict]]:
    """(covered, uncovered) servers: covered = some host of these connections, ONLINE, is that
    server."""
    ids = set(connector_ids)
    covered, uncovered = [], []
    for g in server_inventory(conn, tenant_id):
        online = any(m["connector_id"] in ids and m["status"] == "ONLINE" for m in g["members"])
        (covered if online else uncovered).append(g)
    return covered, uncovered
