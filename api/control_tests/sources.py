"""Is a test's data source there, and is its data current? (#37)

  NONE   no ACTIVE (or backing-off ERROR) connection of the source type → the run is SKIP
  ERROR  a connection's last finished sync FAILED, it never completed a sync, or its last
         success is older than twice its sync interval (and never less than an hour, #97)
         → the run is ERROR, never PASS/FAIL:
         judging a control on data the tool could not refresh would be a comfortable lie
  OK     evaluate, over these connections only

Several connections of one type (two GitHub organisations) are judged together; if any of
them is broken the whole source is ERROR, because a PASS over half the estate proves nothing.

Two sources are not a single connector:
  * `vulnerabilities` — the #69 register, fed by imports, the bundled scanner and connectors.
    Present once anything has filed a scan or a feeding connection is active. Its freshness is
    what `vm.scan_recency` tests, so it is never ERROR for being old.
  * `nessus` / `openvas` — a connection of that type, or (with none) report imports from that
    tool. Only a connection can be stale.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from sqlalchemy import and_, func, select

from api.core.database import t

SOURCE_LABELS = {"github": "GitHub", "fleet": "Fleet / osquery", "vulnerabilities":
                 "Vulnerability register", "wazuh": "Wazuh", "zabbix": "Zabbix",
                 "nessus": "Nessus", "openvas": "OpenVAS / Greenbone"}
USABLE = ("ACTIVE", "ERROR")
#: Connector types whose data lands in the vulnerability register.
VM_FEEDERS = ("vapt", "nessus", "openvas", "fleet")
IMPORT_SOURCE = {"nessus": "IMPORT_NESSUS", "openvas": "IMPORT_OPENVAS"}
#: The shortest staleness window (#97). With the bundled Fleet on a 15-minute sync, 2 × interval
#: alone would be 30 minutes, and one late pass of the sync poller (every
#: `integrations_sync_poll_seconds`, 300 s) would flip every Fleet-based test to ERROR.
STALE_FLOOR_MINUTES = 60


@dataclass
class SourceState:
    status: str                                   # OK | NONE | ERROR
    message: str = ""
    connector_ids: list[str] = field(default_factory=list)


def _minutes_between(older: str, newer: str) -> float:
    fmt = "%Y-%m-%dT%H:%M:%S"
    a = dt.datetime.strptime(older[:19], fmt)
    b = dt.datetime.strptime(newer[:19], fmt)
    return (b - a).total_seconds() / 60


def _connectors(conn, tenant_id: str, types: tuple[str, ...]) -> list[dict]:
    c = t("connectors")
    return [dict(r) for r in conn.execute(
        select(c.c.id, c.c.name, c.c.connector_type, c.c.status, c.c.sync_interval_minutes,
               c.c.last_success_at)
        .where(c.c.tenant_id == tenant_id, c.c.connector_type.in_(types),
               c.c.status.in_(USABLE)).order_by(c.c.name)).mappings()]


def _last_sync_status(conn, tenant_id: str, connector_id: str) -> str | None:
    cs = t("connector_syncs")
    return conn.execute(
        select(cs.c.status).where(cs.c.tenant_id == tenant_id, cs.c.connector_id == connector_id,
                                  cs.c.trigger != "TEST", cs.c.status != "RUNNING")
        .order_by(cs.c.started_at.desc()).limit(1)).scalar()


def stale_after(interval_minutes: int) -> int:
    """Minutes after the last successful sync at which a connection's data is out of date."""
    return max(2 * int(interval_minutes or 0), STALE_FLOOR_MINUTES)


def _health(conn, tenant_id: str, rows: list[dict], now: str) -> SourceState:
    problems = []
    for r in rows:
        last = _last_sync_status(conn, tenant_id, r["id"])
        if last == "FAILED":
            problems.append(f"the last sync of {r['name']} failed")
        elif not r["last_success_at"]:
            problems.append(f"{r['name']} has not completed a sync yet")
        elif _minutes_between(r["last_success_at"], now) > stale_after(r["sync_interval_minutes"]):
            problems.append(f"the data from {r['name']} is out of date (last synced "
                            f"{r['last_success_at'][:16].replace('T', ' ')} UTC)")
    ids = [r["id"] for r in rows]
    if problems:
        text = "; ".join(problems)
        return SourceState("ERROR", text[:1].upper() + text[1:] + ".", ids)
    return SourceState("OK", "", ids)


def resolve(conn, tenant_id: str, source_type: str, now: str) -> SourceState:
    label = SOURCE_LABELS.get(source_type, source_type)
    if source_type == "vulnerabilities":
        vs = t("vuln_scans")
        scans = conn.execute(select(func.count()).select_from(vs).where(
            vs.c.tenant_id == tenant_id)).scalar()
        feeders = _connectors(conn, tenant_id, VM_FEEDERS)
        if not scans and not feeders:
            return SourceState("NONE", "Nothing feeds the vulnerability register yet: import a "
                                       "scanner report, enable the bundled scanner or connect a "
                                       "scanner.")
        return SourceState("OK", "", [r["id"] for r in feeders])

    rows = _connectors(conn, tenant_id, (source_type,))
    if rows:
        return _health(conn, tenant_id, rows, now)
    if source_type in IMPORT_SOURCE:
        vs = t("vuln_scans")
        imported = conn.execute(select(func.count()).select_from(vs).where(and_(
            vs.c.tenant_id == tenant_id, vs.c.source == IMPORT_SOURCE[source_type]))).scalar()
        if imported:
            return SourceState("OK", "", [])
    return SourceState("NONE", f"No active {label} connection. Connect one under "
                               "Integrations to run this test.")
