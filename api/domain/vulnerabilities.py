"""Vulnerability management (#69): the register's rules, in one place.

**The ingest contract is frozen** (PLAN §5.6). #56 (Fleet host CVEs) and #70 (Nessus/OpenVAS API
connectors) call it with their own scans:

    scan_id = create_scan(conn, tenant_id=..., name=..., source="NESSUS_API", ...)
    result  = ingest(conn, tenant_id=..., scan_id=scan_id, items=[VulnItem(...), ...])

`ingest` runs in the caller's transaction and tenant scope, writes nothing to activity_log
(the caller logs ONE entry per scan: the hash chain locks per tenant), and is idempotent per
scan: feeding the same items for the same scan twice changes nothing.

Rules it applies:
  • dedupe on `fingerprint()` — the same finding from any number of scans is one row;
    `times_seen` counts the scans that saw it, `vulnerability_occurrences` records each;
  • SLA: `sla_due_at = first seen + policy days` (DEFAULT_SLA_DAYS unless the organisation
    overrides a severity in vuln_sla_policies); INFO has no SLA by default;
  • owner: from the matched asset (integration_hosts.asset_id, else assets.hostname /
    assets.ip_address equality), only when the row has no owner yet;
  • a CLOSED finding seen again (by a scan newer than the close) reopens: OPEN, reopened_count+1,
    and the SLA clock restarts from that sighting;
  • after the items, open findings this scan's scope covers but no longer detects are CLOSED
    with closed_reason NOT_DETECTED_ON_RESCAN (`close_missing=False` defers that to a later
    `close_not_detected()` for callers that ingest one scan in several batches);
  • severity in context (#95, api/domain/vuln_severity.py): `item.severity` is the SCANNER's grade
    and lands in `scanner_severity`; the rules grade it into `severity` (the effective grade) in
    the same insert/update, and a second pass re-grades every host the batch touched so
    correlation rules see the whole batch. A MANUAL grade is never overridden here.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import uuid
from dataclasses import dataclass, field
from decimal import Decimal
from urllib.parse import urlsplit

from sqlalchemy import and_, func, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from api.core.database import t
from api.core.util import add_days, now_iso
from api.domain import vuln_severity as vsev

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
#: Approved default #3 (PLAN §7). INFO: no SLA unless an organisation sets one.
DEFAULT_SLA_DAYS: dict[str, int | None] = {"CRITICAL": 15, "HIGH": 30, "MEDIUM": 90,
                                           "LOW": 180, "INFO": None}
STATUSES = ("OPEN", "IN_PROGRESS", "FIXED_PENDING_RETEST", "CLOSED", "RISK_ACCEPTED",
            "FALSE_POSITIVE")
OPEN_STATUSES = ("OPEN", "IN_PROGRESS", "FIXED_PENDING_RETEST")
MAX_ACCEPT_DAYS = 365
CLOSED_NOT_DETECTED = "NOT_DETECTED_ON_RESCAN"
CLOSED_RETESTED = "RETEST_VERIFIED"
CLOSED_FALSE_POSITIVE = "FALSE_POSITIVE"

#: Which tools a bundled profile runs. Used to build the runner job and to label scans.
PROFILE_TOOLS = {"PORTS": ("naabu",), "TLS_WEB": ("naabu", "nuclei"),
                 "FULL": ("naabu", "nuclei"), "CONTAINER_IMAGE": ("trivy",),
                 "CUSTOM": ("naabu", "nuclei")}       # #93: naabu only for network templates


@dataclass
class VulnItem:
    """One finding as a parser or connector reports it. Severity is already normalised."""
    title: str
    severity: str                       # CRITICAL | HIGH | MEDIUM | LOW | INFO
    rule_source: str                    # nessus | openvas | burp | nmap | nuclei | naabu | trivy | fleet | …
    rule_id: str | None = None
    cve_ids: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str | None = None
    host: str | None = None
    ip_address: str | None = None
    port: int | None = None
    protocol: str | None = None
    url: str | None = None
    description: str | None = None
    remediation: str | None = None
    raw_excerpt: str | None = None
    integration_host_id: str | None = None
    rule_tags: list[str] = field(default_factory=list)  # #95: Nuclei info.tags, for the rules


@dataclass
class IngestResult:
    scan_id: str
    received: int = 0                   # items passed in
    distinct: int = 0                   # after in-batch dedupe on fingerprint
    created: int = 0                    # new rows in the register
    seen_again: int = 0                 # existing rows this scan saw (for the first time)
    reopened: int = 0                   # CLOSED rows that came back
    auto_closed: int = 0                # open rows in scope this scan no longer saw
    by_severity: dict = field(default_factory=dict)            # effective grade (#95)
    by_scanner_severity: dict = field(default_factory=dict)    # the scanner's own grade
    adjusted: int = 0                   # items whose effective grade differs from the scanner's
    vulnerability_ids: list[str] = field(default_factory=list)

    def counts(self) -> dict:
        return {"received": self.received, "distinct": self.distinct, "new": self.created,
                "seen_again": self.seen_again, "reopened": self.reopened,
                "closed": self.auto_closed, "adjusted": self.adjusted,
                "by_severity": self.by_severity, "by_scanner_severity": self.by_scanner_severity}


# ── pure helpers ────────────────────────────────────────────────────────────────────────

def host_key(host: str | None, ip: str | None = None) -> str:
    return (host or ip or "").strip().lower()


def _url_path(url: str | None) -> str:
    if not url:
        return ""
    parts = urlsplit(url.strip())
    return parts.path if parts.scheme or parts.netloc else url.strip()


def fingerprint(item: VulnItem) -> str:
    """sha256(lower(host or ip) | port | protocol | rule_source | (rule_id or sorted(cve_ids)) | url-path)."""
    rule = item.rule_id if item.rule_id else ",".join(sorted(c.upper() for c in item.cve_ids))
    parts = [host_key(item.host, item.ip_address), "" if item.port is None else str(int(item.port)),
             (item.protocol or "").strip().lower(), (item.rule_source or "").strip().lower(),
             (rule or "").strip(), _url_path(item.url)]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def strip_nul(obj):
    """`obj` with every NUL (0x00) removed from its strings, nested lists and dicts (keys too).

    PostgreSQL refuses NUL in text and jsonb, and one such byte fails the whole ingest
    transaction (#94). JSON decoding turns a scanner's `\\u0000` escape into a real NUL, so
    anything parsed from tool output goes through here before it can reach the database."""
    if isinstance(obj, str):
        return obj.replace("\x00", "") if "\x00" in obj else obj
    if isinstance(obj, dict):
        return {strip_nul(k): strip_nul(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [strip_nul(v) for v in obj]
    return obj


def normalise(item: VulnItem) -> VulnItem:
    item = VulnItem(**{k: strip_nul(v) for k, v in vars(item).items()})
    sev = (item.severity or "INFO").strip().upper()
    if sev not in SEVERITIES:
        sev = "INFO"
    score = item.cvss_score
    if score is not None:
        try:
            score = round(min(10.0, max(0.0, float(score))), 1)
        except (TypeError, ValueError):
            score = None
    port = item.port
    if port is not None:
        try:
            port = int(port)
            port = port if 0 <= port <= 65535 else None
        except (TypeError, ValueError):
            port = None
    return VulnItem(
        title=(item.title or "Untitled finding").strip()[:500] or "Untitled finding",
        severity=sev, rule_source=(item.rule_source or "unknown").strip().lower(),
        rule_id=(item.rule_id or None), cve_ids=sorted({c.strip().upper() for c in item.cve_ids or [] if c}),
        cvss_score=score, cvss_vector=item.cvss_vector, host=(item.host or None),
        ip_address=(item.ip_address or None), port=port,
        protocol=(item.protocol or "").strip().lower() or None, url=item.url or None,
        description=item.description, remediation=item.remediation,
        raw_excerpt=(item.raw_excerpt or None) and item.raw_excerpt[:4096],
        integration_host_id=item.integration_host_id, rule_tags=vsev.clean_tags(item.rule_tags))


def sla_due(start_iso: str, days: int | None) -> str | None:
    return add_days(start_iso[:10], days) if days else None


def sla_state(row: dict, today: str, warn_days: int = 7) -> str:
    """overdue | due_soon | ok | none | closed — for open rows only; others are `closed`."""
    if row.get("status") not in OPEN_STATUSES:
        return "closed"
    due = row.get("sla_due_at")
    if not due:
        return "none"
    if due[:10] < today:
        return "overdue"
    if due[:10] <= add_days(today, warn_days):
        return "due_soon"
    return "ok"


def host_in_scope(key: str, covered: list[str] | set[str]) -> bool:
    if not key:
        return False
    for c in covered:
        c = (c or "").strip().lower()
        if not c:
            continue
        if c == key:
            return True
        if "/" in c:
            try:
                if ipaddress.ip_address(key) in ipaddress.ip_network(c, strict=False):
                    return True
            except ValueError:
                continue
    return False


def today_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).date().isoformat()


# ── SLA policy ──────────────────────────────────────────────────────────────────────────

def sla_policy(conn, tenant_id: str) -> dict[str, dict]:
    """severity → {"days": int|None, "default": int|None, "overridden": bool}."""
    pol = t("vuln_sla_policies")
    rows = {r["severity"]: r["days"] for r in conn.execute(
        select(pol.c.severity, pol.c.days).where(pol.c.tenant_id == tenant_id)).mappings()}
    return {s: {"days": rows[s] if s in rows else DEFAULT_SLA_DAYS[s],
                "default": DEFAULT_SLA_DAYS[s], "overridden": s in rows} for s in SEVERITIES}


def sla_days(conn, tenant_id: str) -> dict[str, int | None]:
    return {s: v["days"] for s, v in sla_policy(conn, tenant_id).items()}


def recompute_sla(conn, tenant_id: str) -> int:
    """After a policy change: every open row without a manual override gets the new due date."""
    days = sla_days(conn, tenant_id)
    v = t("vulnerabilities")
    rows = conn.execute(select(v.c.id, v.c.severity, v.c.first_seen_at, v.c.sla_due_at).where(
        v.c.tenant_id == tenant_id, v.c.status.in_(OPEN_STATUSES), v.c.sla_overridden.is_(False))
    ).mappings().all()
    changed = 0
    for r in rows:
        due = sla_due(r["first_seen_at"], days[r["severity"]])
        if due != r["sla_due_at"]:
            conn.execute(update(v).where(v.c.id == r["id"], v.c.tenant_id == tenant_id)
                         .values(sla_due_at=due))
            changed += 1
    return changed


# ── asset / owner matching ──────────────────────────────────────────────────────────────

class _Matcher:
    """Loads the tenant's assets and integration hosts once per ingest."""

    def __init__(self, conn, tenant_id: str):
        a, ih = t("assets"), t("integration_hosts")
        self.assets: dict[str, dict] = {}
        self.by_name: dict[str, str] = {}
        self.by_ip: dict[str, str] = {}
        for r in conn.execute(select(a.c.id, a.c.hostname, a.c.ip_address, a.c.owner_person_id)
                              .where(a.c.tenant_id == tenant_id)).mappings():
            self.assets[r["id"]] = dict(r)
            if r["hostname"]:
                self.by_name.setdefault(r["hostname"].strip().lower(), r["id"])
            if r["ip_address"]:
                self.by_ip.setdefault(r["ip_address"].strip().lower(), r["id"])
        self.hosts: dict[str, dict] = {}
        self.host_by_name: dict[str, str] = {}
        self.host_by_ip: dict[str, str] = {}
        for r in conn.execute(select(ih.c.id, ih.c.hostname, ih.c.ip_addresses, ih.c.asset_id)
                              .where(ih.c.tenant_id == tenant_id,
                                     ih.c.status != "REMOVED")).mappings():
            self.hosts[r["id"]] = dict(r)
            if r["hostname"]:
                self.host_by_name.setdefault(r["hostname"].strip().lower(), r["id"])
            for ip in r["ip_addresses"] or []:
                self.host_by_ip.setdefault(ip.strip().lower(), r["id"])

    def match(self, item: VulnItem) -> tuple[str | None, str | None, str | None]:
        """(asset_id, integration_host_id, owner_person_id)."""
        name = (item.host or "").strip().lower()
        ip = (item.ip_address or "").strip().lower()
        host_id = item.integration_host_id if item.integration_host_id in self.hosts else None
        if host_id is None:
            host_id = self.host_by_name.get(name) or self.host_by_ip.get(ip) or self.host_by_ip.get(name)
        asset_id = self.hosts[host_id]["asset_id"] if host_id else None
        if asset_id is None:
            asset_id = self.by_name.get(name) or self.by_ip.get(ip) or self.by_ip.get(name)
        owner = self.assets[asset_id]["owner_person_id"] if asset_id in self.assets else None
        return asset_id, host_id, owner


# ── scans ───────────────────────────────────────────────────────────────────────────────

def create_scan(conn, *, tenant_id: str, name: str, source: str, scan_date: str | None = None,
                status: str = "RUNNING", profile: str | None = None,
                connector_id: str | None = None, schedule_id: str | None = None,
                external_scan_id: str | None = None, scope_key: str | None = None,
                covered_hosts: list[str] | None = None, created_by_user_id: str | None = None,
                tool_versions: dict | None = None, scope: dict | None = None,
                scope_digest: str | None = None) -> str:
    """Insert a vuln_scans row and return its id. `scope_key` defaults to the source, so two
    pulls from the same connector are "the same scope" for the auto-close rule."""
    sid, now = str(uuid.uuid4()), now_iso()
    # Hosts, versions and the name can come straight from an uploaded file (a CSV import
    # never goes through normalise()), and one NUL fails the insert (#94).
    name, covered_hosts, tool_versions = strip_nul((name, covered_hosts, tool_versions))
    conn.execute(insert(t("vuln_scans")).values(
        id=sid, tenant_id=tenant_id, name=name[:300], source=source, profile=profile,
        connector_id=connector_id, schedule_id=schedule_id, status=status,
        progress_pct=0 if status in ("QUEUED", "RUNNING") else None,
        external_scan_id=external_scan_id, scope_key=scope_key or source,
        covered_hosts=sorted({h.strip().lower() for h in covered_hosts or [] if h and h.strip()}),
        scan_date=scan_date or now, started_at=now if status == "RUNNING" else None,
        tool_versions=tool_versions or {}, counts={}, created_by_user_id=created_by_user_id,
        created_at=now, updated_at=now,
        # Only when given: a None would be stored as JSON null, not SQL NULL.
        **({"scope": scope, "scope_digest": scope_digest} if scope is not None else {})))
    return sid


def find_scan(conn, tenant_id: str, source: str, external_scan_id: str) -> dict | None:
    s = t("vuln_scans")
    row = conn.execute(select(s).where(s.c.tenant_id == tenant_id, s.c.source == source,
                                       s.c.external_scan_id == external_scan_id)).mappings().first()
    return dict(row) if row else None


def _scan(conn, tenant_id: str, scan_id: str) -> dict:
    s = t("vuln_scans")
    row = conn.execute(select(s).where(s.c.id == scan_id, s.c.tenant_id == tenant_id)
                       ).mappings().first()
    if row is None:
        raise LookupError(f"scan {scan_id} not found in this organisation")
    return dict(row)


# ── ingest ──────────────────────────────────────────────────────────────────────────────

def _dedupe(items: list[VulnItem]) -> dict[str, VulnItem]:
    """Within one batch: one item per fingerprint, keeping the most severe description. The
    comparison is on the SCANNER's grade (`item.severity`), before any rule runs."""
    out: dict[str, VulnItem] = {}
    for raw in items:
        it = normalise(raw)
        fp = fingerprint(it)
        prev = out.get(fp)
        if prev is None or SEVERITY_RANK[it.severity] < SEVERITY_RANK[prev.severity]:
            if prev is not None:
                it.cve_ids = sorted(set(it.cve_ids) | set(prev.cve_ids))
                it.rule_tags = sorted(set(it.rule_tags) | set(prev.rule_tags))
            out[fp] = it
        else:
            prev.cve_ids = sorted(set(prev.cve_ids) | set(it.cve_ids))
            prev.rule_tags = sorted(set(prev.rule_tags) | set(it.rule_tags))
    return out


def _decimal(v: float | None):
    return None if v is None else Decimal(str(v))


def ingest(conn, *, tenant_id: str, scan_id: str, items: list[VulnItem],
           close_missing: bool = True) -> IngestResult:
    scan = _scan(conn, tenant_id, scan_id)
    res = IngestResult(scan_id=scan_id, received=len(items))
    batch = _dedupe(items)
    res.distinct = len(batch)
    seen_at = scan["scan_date"]
    v, occ = t("vulnerabilities"), t("vulnerability_occurrences")
    days = sla_days(conn, tenant_id)
    matcher = _Matcher(conn, tenant_id)
    grader = vsev.Grader(conn, tenant_id)

    existing: dict[str, dict] = {}
    fps = list(batch)
    for i in range(0, len(fps), 500):
        for r in conn.execute(select(v).where(v.c.tenant_id == tenant_id,
                                              v.c.fingerprint.in_(fps[i:i + 500]))).mappings():
            existing[r["fingerprint"]] = dict(r)
    already = set(conn.execute(select(occ.c.vulnerability_id).where(
        occ.c.tenant_id == tenant_id, occ.c.scan_id == scan_id)).scalars())

    covered = set(scan["covered_hosts"] or [])
    now = now_iso()
    # Correlation (#95): what each host already has in the register, plus the whole batch.
    touched = {vsev.corr_key(it.ip_address, it.host) for it in batch.values()} - {""}
    host_keys = vsev.present_keys(conn, tenant_id, touched)
    for it in batch.values():
        k = vsev.corr_key(it.ip_address, it.host)
        if k:
            host_keys[k] |= vsev.host_facts(it.rule_id, it.port)
    for fp, it in batch.items():
        res.by_scanner_severity[it.severity] = res.by_scanner_severity.get(it.severity, 0) + 1
        key = host_key(it.host, it.ip_address)
        covered |= {h.lower() for h in (it.host, it.ip_address) if h}
        asset_id, host_id, owner = matcher.match(it)
        row = existing.get(fp)
        g = grader.grade(scanner_severity=it.severity, port=it.port, rule_id=it.rule_id,
                         tags=it.rule_tags or (row or {}).get("rule_tags"), ip=it.ip_address,
                         host=it.host, asset_id=(row or {}).get("asset_id") or asset_id,
                         host_keys=host_keys.get(vsev.corr_key(it.ip_address, it.host), set()))
        if row is None:
            vid = str(uuid.uuid4())
            stmt = pg_insert(v).values(
                id=vid, tenant_id=tenant_id, fingerprint=fp, title=it.title,
                rule_source=it.rule_source, rule_id=it.rule_id, cve_ids=it.cve_ids,
                scanner_severity=it.severity, **vsev.grade_values(g, now=now),
                rule_tags=it.rule_tags, cvss_score=_decimal(it.cvss_score),
                cvss_vector=it.cvss_vector, description=it.description,
                remediation=it.remediation, host=it.host, ip_address=it.ip_address,
                port=it.port, protocol=it.protocol, url=it.url, asset_id=asset_id,
                integration_host_id=host_id, owner_person_id=owner,
                sla_due_at=sla_due(seen_at, days[g.severity]), status="OPEN",
                first_seen_at=seen_at, last_seen_at=seen_at, last_scan_id=scan_id,
                times_seen=1, created_at=now, updated_at=now)
            # A concurrent ingest of the same finding (two scans finishing together) must
            # not turn into a 500: the loser simply reads the winner's row as "existing".
            inserted = conn.execute(stmt.on_conflict_do_nothing(
                index_elements=["tenant_id", "fingerprint"]).returning(v.c.id)).scalar()
            if inserted:
                res.created += 1
                res.vulnerability_ids.append(vid)
                _occurrence(conn, tenant_id, vid, scan_id, seen_at, it, g)
                continue
            row = dict(conn.execute(select(v).where(v.c.tenant_id == tenant_id,
                                                    v.c.fingerprint == fp)).mappings().one())
        res.vulnerability_ids.append(row["id"])
        if row["id"] in already:
            continue                                     # this scan already counted it
        manual = row["severity_source"] == "MANUAL"
        if manual:                                       # a person's grade stands
            g = vsev.Grade(severity=row["severity"], source="MANUAL", reason=row["severity_reason"])
        _occurrence(conn, tenant_id, row["id"], scan_id, seen_at, it, g)
        res.seen_again += 1
        values: dict = {"times_seen": v.c.times_seen + 1}
        newest = seen_at >= row["last_seen_at"]
        effective = row["severity"]
        if newest:
            values.update(last_seen_at=seen_at, last_scan_id=scan_id, title=it.title,
                          scanner_severity=it.severity, cvss_score=_decimal(it.cvss_score),
                          cvss_vector=it.cvss_vector or row["cvss_vector"],
                          cve_ids=sorted(set(row["cve_ids"] or []) | set(it.cve_ids)),
                          rule_tags=it.rule_tags or row["rule_tags"] or [],
                          description=it.description or row["description"],
                          remediation=it.remediation or row["remediation"])
            if not manual:
                values.update(vsev.grade_values(g, now=now))
                effective = g.severity
            if effective != row["severity"] and not row["sla_overridden"] \
                    and row["status"] in OPEN_STATUSES:
                values["sla_due_at"] = sla_due(row["first_seen_at"], days[effective])
        if row["asset_id"] is None and asset_id:
            values["asset_id"] = asset_id
        if row["integration_host_id"] is None and host_id:
            values["integration_host_id"] = host_id
        if row["owner_person_id"] is None and owner:
            values["owner_person_id"] = owner
        if row["status"] == "CLOSED" and newest and seen_at > (row["closed_at"] or ""):
            values.update(status="OPEN", reopened_count=v.c.reopened_count + 1, closed_at=None,
                          closed_reason=None, closed_by_user_id=None)
            if not row["sla_overridden"]:
                values["sla_due_at"] = sla_due(seen_at, days[effective])
            res.reopened += 1
        elif row["status"] == "FIXED_PENDING_RETEST" and newest:
            values["status"] = "OPEN"                    # the retest failed: still there
        conn.execute(update(v).where(v.c.id == row["id"], v.c.tenant_id == tenant_id)
                     .values(**values))

    # Second pass: with the whole batch in the register, re-grade every host it touched, then
    # record the final grade on this scan's sightings of whatever that pass moved.
    moved = vsev.regrade_hosts(conn, tenant_id, grader, touched, days)
    if moved:
        for i in range(0, len(moved), 500):
            conn.execute(update(occ).where(
                occ.c.tenant_id == tenant_id, occ.c.scan_id == scan_id,
                occ.c.vulnerability_id.in_(moved[i:i + 500]),
                v.c.id == occ.c.vulnerability_id, v.c.tenant_id == occ.c.tenant_id).values(
                adjusted_severity=v.c.severity, severity_rule_id=v.c.severity_rule_id,
                severity_reason=v.c.severity_reason))
    _count_effective(conn, tenant_id, res)

    conn.execute(update(t("vuln_scans")).where(t("vuln_scans").c.id == scan_id,
                                               t("vuln_scans").c.tenant_id == tenant_id)
                 .values(covered_hosts=sorted(covered)))
    if close_missing:
        res.auto_closed = len(close_not_detected(conn, tenant_id=tenant_id, scan_id=scan_id))
    _store_counts(conn, tenant_id, scan_id, res)
    return res


def _occurrence(conn, tenant_id, vid, scan_id, seen_at, it: VulnItem, g: "vsev.Grade") -> None:
    occ = t("vulnerability_occurrences")
    conn.execute(pg_insert(occ).values(
        tenant_id=tenant_id, vulnerability_id=vid, scan_id=scan_id, seen_at=seen_at,
        severity=it.severity, cvss_score=_decimal(it.cvss_score),
        adjusted_severity=g.severity, severity_rule_id=g.rule_id, severity_reason=g.reason,
        raw_excerpt=it.raw_excerpt).on_conflict_do_nothing())


def _count_effective(conn, tenant_id: str, res: IngestResult) -> None:
    """by_severity on the EFFECTIVE grade, once both passes are done (one count per item)."""
    v = t("vulnerabilities")
    ids = res.vulnerability_ids
    grade: dict[str, tuple[str, str]] = {}
    for i in range(0, len(ids), 500):
        for r in conn.execute(select(v.c.id, v.c.severity, v.c.scanner_severity).where(
                v.c.tenant_id == tenant_id, v.c.id.in_(ids[i:i + 500]))):
            grade[r[0]] = (r[1], r[2])
    for vid in ids:
        if vid in grade:
            eff, scanner = grade[vid]
            res.by_severity[eff] = res.by_severity.get(eff, 0) + 1
            res.adjusted += eff != scanner


def _store_counts(conn, tenant_id: str, scan_id: str, res: IngestResult) -> None:
    s = t("vuln_scans")
    prev = conn.execute(select(s.c.counts).where(s.c.id == scan_id, s.c.tenant_id == tenant_id)
                        ).scalar() or {}
    merged = res.counts()
    if prev:                                 # several batches of one scan add up
        for k in ("received", "distinct", "new", "seen_again", "reopened", "closed", "adjusted"):
            merged[k] = int(prev.get(k, 0)) + merged[k]
        for key, part in (("by_severity", res.by_severity),
                          ("by_scanner_severity", res.by_scanner_severity)):
            acc = dict(prev.get(key) or {})
            for k, n in part.items():
                acc[k] = int(acc.get(k, 0)) + n
            merged[key] = acc
    conn.execute(update(s).where(s.c.id == scan_id, s.c.tenant_id == tenant_id)
                 .values(counts=merged, updated_at=now_iso()))


def close_not_detected(conn, *, tenant_id: str, scan_id: str) -> list[str]:
    """Close open findings this scan's scope covers that the scan did not see.

    "The same scope" means: the finding's host is one this scan covered, AND the finding was
    found before by a scan with the same scope_key (an Nmap import never closes a Nessus
    finding; a PORTS scan never closes what only a FULL scan can find), AND this scan is not
    older than the finding's last sighting (importing last year's report closes nothing).
    """
    scan = _scan(conn, tenant_id, scan_id)
    covered = scan["covered_hosts"] or []
    if not covered or not scan["scope_key"]:
        return []
    v, occ, s = t("vulnerabilities"), t("vulnerability_occurrences"), t("vuln_scans")
    seen_here = select(occ.c.vulnerability_id).where(occ.c.scan_id == scan_id)
    same_scope_before = (select(occ.c.vulnerability_id)
                         .join(s, and_(s.c.id == occ.c.scan_id, s.c.tenant_id == occ.c.tenant_id))
                         .where(s.c.tenant_id == tenant_id, s.c.scope_key == scan["scope_key"],
                                s.c.id != scan_id))
    candidates = conn.execute(select(v.c.id, v.c.host, v.c.ip_address).where(
        v.c.tenant_id == tenant_id, v.c.status.in_(OPEN_STATUSES),
        v.c.last_seen_at <= scan["scan_date"],
        ~v.c.id.in_(seen_here), v.c.id.in_(same_scope_before))).mappings().all()
    ids = [c["id"] for c in candidates
           if host_in_scope(host_key(c["host"], c["ip_address"]), covered)
           or host_in_scope((c["ip_address"] or "").lower(), covered)]
    if ids:
        # Closed "as of" the scan that missed it, not as of now: a later-dated report that
        # finds it again must reopen it, even when the reports are imported out of order.
        conn.execute(update(v).where(v.c.tenant_id == tenant_id, v.c.id.in_(ids)).values(
            status="CLOSED", closed_at=scan["scan_date"], closed_reason=CLOSED_NOT_DETECTED,
            closed_by_user_id=None))
    return ids


# ── evidence ────────────────────────────────────────────────────────────────────────────

def store_report_evidence(conn, *, tenant_id: str, data: bytes, filename: str,
                          mime_type: str | None, title: str, source_type: str,
                          connector_type: str, source_label: str, source_ref: str | None,
                          member_id: str | None, saved_keys: list[str],
                          valid_days: int = 365) -> tuple[str, str]:
    """A scan report as source-tagged evidence (#36 evidence_sources). Returns
    (evidence_id, file_id). The vault key is appended to `saved_keys` so the caller can remove
    the blob if its transaction rolls back."""
    from api.core import storage
    key, sha, size = storage.save(tenant_id, data, filename)
    saved_keys.append(key)
    now, today = now_iso(), today_utc()
    file_id, ev_id = str(uuid.uuid4()), str(uuid.uuid4())
    conn.execute(insert(t("files")).values(
        id=file_id, tenant_id=tenant_id, storage_key=key, original_name=filename,
        mime_type=mime_type or "application/octet-stream", size_bytes=size, sha256=sha,
        uploaded_by_member_id=member_id, created_at=now))
    conn.execute(insert(t("evidence")).values(
        id=ev_id, tenant_id=tenant_id, title=title[:300], evidence_type="Report", medium="FILE",
        state="FULFILLED", file_id=file_id, issued_at=today,
        valid_until=add_days(today, valid_days), created_by_member_id=member_id, created_at=now))
    conn.execute(insert(t("evidence_sources")).values(
        evidence_id=ev_id, tenant_id=tenant_id, source_type=source_type, connector_id=None,
        connector_type=connector_type, source_label=source_label[:200],
        evidence_key=None, source_ref=source_ref, first_collected_at=now, last_collected_at=now))
    return ev_id, file_id


# ── lifecycle helpers used by the daily job ─────────────────────────────────────────────

def reopen_expired_acceptances(conn, tenant_id: str, today: str | None = None) -> list[dict]:
    """RISK_ACCEPTED rows whose acceptance has lapsed go back to OPEN (SLA restarts today)."""
    today = today or today_utc()
    v = t("vulnerabilities")
    rows = conn.execute(select(v.c.id, v.c.title, v.c.severity, v.c.owner_person_id,
                               v.c.accepted_until, v.c.sla_overridden).where(
        v.c.tenant_id == tenant_id, v.c.status == "RISK_ACCEPTED",
        func.substr(v.c.accepted_until, 1, 10) < today)).mappings().all()
    days = sla_days(conn, tenant_id)
    for r in rows:
        values = {"status": "OPEN", "reopened_count": v.c.reopened_count + 1}
        if not r["sla_overridden"]:
            values["sla_due_at"] = sla_due(today, days[r["severity"]])
        conn.execute(update(v).where(v.c.id == r["id"], v.c.tenant_id == tenant_id).values(**values))
    return [dict(r) for r in rows]


def open_counts(conn, tenant_id: str, today: str | None = None) -> dict:
    today = today or today_utc()
    v = t("vulnerabilities")
    out = {s: {"open": 0, "overdue": 0} for s in SEVERITIES}
    for r in conn.execute(select(v.c.severity, func.count().label("n"),
                                 func.count().filter(and_(
                                     v.c.sla_due_at.isnot(None),
                                     func.substr(v.c.sla_due_at, 1, 10) < today)).label("late"))
                          .where(v.c.tenant_id == tenant_id, v.c.status.in_(OPEN_STATUSES))
                          .group_by(v.c.severity)).mappings():
        out[r["severity"]] = {"open": r["n"], "overdue": r["late"]}
    return out


__all__ = ["VulnItem", "IngestResult", "ingest", "fingerprint", "create_scan", "find_scan",
           "close_not_detected", "SEVERITIES", "DEFAULT_SLA_DAYS", "OPEN_STATUSES"]
