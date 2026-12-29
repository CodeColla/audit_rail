"""Bundled VAPT scans (#69): the allow-list rules and the scan lifecycle.

    queue_scan()   QUEUED row + its scope, in the caller's transaction (router or scheduler)
    submit()       hand the job to the runner                         → RUNNING (or FAILED)
    poll()         ask the runner how it is going; on COMPLETED fetch results → finish()
    finish()       parse the tools' output → ingest() → scan report PDF → evidence → COMPLETED
    cancel()       QUEUED/RUNNING → CANCELLED (best-effort cancel on the runner)

Rules kept here rather than in the router: HTTP to the runner happens with NO database
transaction open, every write runs in `tenant_scope(tid), engine.begin()`, and each scan writes
ONE activity_log entry when it ends, never one per finding. None of `submit`, `poll` or
`finish` raises into the scheduler or a BackgroundTask: failures are recorded on the scan.

Targets are checked twice: here (allow-listed, enabled, the right kind for the profile, not an
obviously internal address) and again by the runner, which also refuses Docker networks and
AuditRail's own hosts (it knows them; the API does not).
"""

from __future__ import annotations

import datetime as dt
import functools
import ipaddress
import json
import re
from urllib.parse import urlsplit

from sqlalchemy import insert, select, update

from api.core import activity, webhooks
from api.core.config import settings
from api.core.database import engine, t, tenant_scope
from api.core.logging import logger
from api.core.util import add_days, add_months, now_iso
from api.domain import vapt_scope
from api.domain import vulnerabilities as vm
from api.integrations import vapt_runner as runner

PROFILES = {
    "PORTS": "Port discovery (naabu connect scan). Lists open ports and services; changes nothing.",
    "TLS_WEB": "Ports, then nuclei TLS, HTTP and misconfiguration checks on what answers.",
    "FULL": "Ports, then every nuclei template except intrusive, DoS and fuzzing ones "
            "(assessment only, never exploitation).",
    "CONTAINER_IMAGE": "Trivy scan of a container image by reference (registry reachable from "
                       "the scanner), using its offline vulnerability database.",
    "CUSTOM": "Nuclei templates you handpick by tag, category, severity or id (ports first only "
              "when a network template is picked). Code, headless and intrusive, DoS, fuzzing "
              "and brute-force templates are never available.",
}
TARGET_KINDS = ("HOST", "CIDR", "URL", "IMAGE")
FREQUENCIES = ("WEEKLY", "MONTHLY", "QUARTERLY")
#: Largest network one target may name: a typo in a prefix must not become a /8 sweep.
MIN_PREFIX = {4: 20, 6: 116}
_HOSTNAME = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$")
_IMAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-/:@]{0,254}$")
_DENIED_NETS = [ipaddress.ip_network(n) for n in (
    "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "127.0.0.0/8", "0.0.0.0/8",
    "255.255.255.255/32", "fe80::/10", "ff00::/8", "::1/128", "::/128")]


class TargetError(ValueError):
    """A target or scan request that may not be scanned. The message is shown to the user."""


# ── allow-list rules ────────────────────────────────────────────────────────────────────

def _denied_ip(net) -> bool:
    return any(net.version == d.version and net.overlaps(d) for d in _DENIED_NETS)


def normalise_target(kind: str, value: str) -> str:
    """The canonical value to store, or TargetError. Pure."""
    kind = (kind or "").upper()
    v = (value or "").strip()
    if kind not in TARGET_KINDS:
        raise TargetError(f"kind must be one of {', '.join(TARGET_KINDS)}")
    if not v or len(v) > 300:
        raise TargetError("the target value is empty or too long")
    if kind == "HOST":
        try:
            ip = ipaddress.ip_address(v)
        except ValueError:
            if not _HOSTNAME.match(v) or "." not in v:
                raise TargetError(f"{v!r} is not an IP address or a fully qualified host name") from None
            if v.lower().rstrip(".") in ("localhost",) or v.lower().endswith(".localhost"):
                raise TargetError("localhost cannot be scanned")
            return v.lower().rstrip(".")
        if _denied_ip(ipaddress.ip_network(ip)):
            raise TargetError(f"{v} is a loopback, link-local, multicast or reserved address and "
                              "cannot be scanned")
        return str(ip)
    if kind == "CIDR":
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise TargetError(f"{v!r} is not a network in CIDR form (e.g. 10.0.4.0/24)") from None
        if net.prefixlen < MIN_PREFIX[net.version]:
            raise TargetError(f"{v} is too large to scan in one target (at most "
                              f"/{MIN_PREFIX[net.version]}); split it into smaller networks")
        if _denied_ip(net):
            raise TargetError(f"{v} overlaps a loopback, link-local, multicast or reserved range")
        return str(net)
    if kind == "URL":
        parts = urlsplit(v)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise TargetError(f"{v!r} must be an http:// or https:// URL")
        normalise_target("HOST", parts.hostname)
        return v
    if not _IMAGE.match(v) or ".." in v:
        raise TargetError(f"{v!r} is not a container image reference (e.g. registry.example.com/app:1.2)")
    return v


def covered_by(kind: str, value: str) -> str:
    """The host key a target contributes to a scan's covered_hosts."""
    if kind == "URL":
        return (urlsplit(value).hostname or value).lower()
    return value.lower()


def check_profile_targets(profile: str, targets: list[dict]) -> None:
    if profile not in PROFILES:
        raise TargetError(f"profile must be one of {', '.join(PROFILES)}")
    if not targets:
        raise TargetError("choose at least one approved target")
    images = [x for x in targets if x["kind"] == "IMAGE"]
    if profile == "CONTAINER_IMAGE" and len(images) != len(targets):
        raise TargetError("the container-image profile scans IMAGE targets only")
    if profile != "CONTAINER_IMAGE" and images:
        raise TargetError("IMAGE targets are scanned with the container-image profile only")


def allowed_targets(conn, tenant_id: str, target_ids: list[str]) -> list[dict]:
    """The requested targets, or TargetError naming the first that is not on this
    organisation's enabled allow-list. Never silently drops one."""
    ids = list(dict.fromkeys(target_ids or []))
    if not ids:
        raise TargetError("choose at least one approved target")
    vt = t("vuln_scan_targets")
    rows = {r["id"]: dict(r) for r in conn.execute(select(vt).where(
        vt.c.tenant_id == tenant_id, vt.c.id.in_(ids))).mappings()}
    for tid in ids:
        r = rows.get(tid)
        if r is None:
            raise TargetError("a requested target is not on this organisation's scan allow-list")
        if not r["enabled"]:
            raise TargetError(f"target {r['name']} is disabled on the allow-list")
    return [rows[i] for i in ids]


# ── lifecycle ───────────────────────────────────────────────────────────────────────────

def queue_scan(conn, *, tenant_id: str, name: str, profile: str, targets: list[dict],
               user_id: str | None, schedule_id: str | None = None,
               scope: dict | None = None) -> str:
    check_profile_targets(profile, targets)
    # [1.6.0 #93] a CUSTOM scan's scope is its selection, so close_not_detected only compares
    # runs of the same selection.
    digest = None
    if profile == "CUSTOM":
        try:
            scope = vapt_scope.normalise(scope)
        except vapt_scope.ScopeError as e:
            raise TargetError(str(e)) from None
        digest = vapt_scope.digest(scope)
    elif scope:
        raise TargetError("a template selection is only used by the custom profile")
    scan_id = vm.create_scan(
        conn, tenant_id=tenant_id, name=name, source="BUNDLED_VAPT", status="QUEUED",
        profile=profile, schedule_id=schedule_id,
        scope_key=vapt_scope.scope_key(digest) if digest else f"vapt:{profile}",
        covered_hosts=[covered_by(x["kind"], x["value"]) for x in targets],
        created_by_user_id=user_id, scope=scope if digest else None, scope_digest=digest)
    for x in targets:
        conn.execute(insert(t("vuln_scan_scope")).values(
            tenant_id=tenant_id, scan_id=scan_id, target_id=x["id"]))
    return scan_id


def _job(scan: dict, targets: list[dict]) -> dict:
    job = {"label": scan["id"], "profile": scan["profile"],
           "targets": [{"kind": x["kind"], "value": x["value"]} for x in targets],
           # The runner applies these itself; sent so the job record shows what was asked for.
           "rate_limits": {"nuclei": {"rl": 50, "c": 10}, "naabu": {"rate": 500}}}
    if scan["profile"] == "CUSTOM":                                   # [1.6.0 #93]
        job["scope"] = vapt_scope.selection(scan.get("scope") or {})
    return job


def _set(tenant_id: str, scan_id: str, **values) -> None:
    s = t("vuln_scans")
    with tenant_scope(tenant_id), engine.begin() as conn:
        conn.execute(update(s).where(s.c.id == scan_id, s.c.tenant_id == tenant_id)
                     .values(updated_at=now_iso(), **values))


def _fail(tenant_id: str, scan_id: str, message: str, *, log: bool = True,
          exception: BaseException | None = None) -> None:
    _set(tenant_id, scan_id, status="FAILED", error=message[:1000], finished_at=now_iso())
    if log:
        detail = {"error": message[:300]}
        if exception is not None:
            # The class only, never str(e) (api/CLAUDE.md): enough to tell a DataError from
            # a ParseError in the activity log without leaking SQL or payload text.
            detail["exception"] = f"{type(exception).__module__}.{type(exception).__qualname__}"
        activity.log(tenant_id=tenant_id, actor_user_id=None, action="vulnerability.scan_failed",
                     entity_type="vuln_scan", entity_id=scan_id, detail=detail)


def _load(tenant_id: str, scan_id: str):
    s, sc, vt = t("vuln_scans"), t("vuln_scan_scope"), t("vuln_scan_targets")
    with tenant_scope(tenant_id), engine.begin() as conn:
        scan = conn.execute(select(s).where(s.c.id == scan_id, s.c.tenant_id == tenant_id)
                            ).mappings().first()
        if scan is None:
            return None, [], None, None
        targets = [dict(r) for r in conn.execute(
            select(vt).join(sc, (sc.c.target_id == vt.c.id) & (sc.c.tenant_id == vt.c.tenant_id))
            .where(sc.c.scan_id == scan_id, sc.c.tenant_id == tenant_id)).mappings()]
        try:
            connector_id, token = runner.token_for(conn, tenant_id)
        except runner.RunnerUnavailable as e:
            return dict(scan), targets, None, str(e)
    return dict(scan), targets, (connector_id, token), None


def submit(tenant_id: str, scan_id: str) -> str:
    """QUEUED → RUNNING. Returns the new status. Never raises."""
    try:
        scan, targets, cred, problem = _load(tenant_id, scan_id)
        if scan is None or scan["status"] != "QUEUED":
            return scan["status"] if scan else "MISSING"
        if problem:
            _fail(tenant_id, scan_id, problem)
            return "FAILED"
        if not targets:
            _fail(tenant_id, scan_id, "every target of this scan was removed from the allow-list")
            return "FAILED"
        connector_id, token = cred
        try:
            out = runner.submit(token, _job(scan, targets))          # no transaction open
        except runner.RunnerUnavailable as e:
            _fail(tenant_id, scan_id, str(e))
            return "FAILED"
        job_id = str((out or {}).get("id") or "")
        if not job_id:
            _fail(tenant_id, scan_id, "the scanner accepted the job but returned no id")
            return "FAILED"
        if (out or {}).get("status") == "REJECTED":
            _fail(tenant_id, scan_id, f"the scanner refused the targets: {out.get('error') or 'deny-list'}")
            return "FAILED"
        extra = {}
        resolved = (out or {}).get("scope")
        if scan["profile"] == "CUSTOM" and isinstance(resolved, dict):     # [1.6.0 #93]
            # What the selection meant in the scanner's own template index, for the record.
            extra["scope"] = {**(scan.get("scope") or {}),
                              "index_version": resolved.get("index_version"),
                              "resolved_count": resolved.get("resolved")}
        _set(tenant_id, scan_id, status="RUNNING", runner_job_id=job_id, connector_id=connector_id,
             started_at=now_iso(), progress_pct=0, **extra)
        return "RUNNING"
    except Exception as e:                                             # noqa: BLE001
        logger.error(f"vapt submit failed for scan {scan_id} (tenant {tenant_id}): {e!r}")
        try:
            _fail(tenant_id, scan_id, "internal error while starting the scan")
        except Exception:                                              # noqa: BLE001
            pass
        return "FAILED"


def _timed_out(scan: dict) -> bool:
    started = scan.get("started_at")
    if not started:
        return False
    try:
        at = dt.datetime.strptime(started[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return False
    limit = dt.timedelta(minutes=settings.vapt_scan_timeout_minutes)
    return dt.datetime.now(dt.timezone.utc) - at > limit


def poll(tenant_id: str, scan_id: str) -> str:
    """Advance one RUNNING scan. Returns its status afterwards. Never raises."""
    try:
        scan, targets, cred, problem = _load(tenant_id, scan_id)
        if scan is None or scan["status"] != "RUNNING" or not scan["runner_job_id"]:
            return scan["status"] if scan else "MISSING"
        if problem:
            _fail(tenant_id, scan_id, problem)
            return "FAILED"
        _cid, token = cred
        try:
            st = runner.status(token, scan["runner_job_id"])
        except runner.RunnerUnavailable as e:
            if _timed_out(scan):
                _fail(tenant_id, scan_id, f"the scanner stopped answering: {e}")
                return "FAILED"
            return "RUNNING"                 # transient: try again on the next poll
        state = str(st.get("status") or "").upper()
        if state in ("QUEUED", "RUNNING"):
            if _timed_out(scan):
                try:
                    runner.cancel(token, scan["runner_job_id"])
                except runner.RunnerUnavailable:
                    pass
                _fail(tenant_id, scan_id, f"timed out after {settings.vapt_scan_timeout_minutes} minutes")
                return "FAILED"
            pct = st.get("progress")
            if isinstance(pct, (int, float)):
                _set(tenant_id, scan_id, progress_pct=max(0, min(99, int(pct))))
            return "RUNNING"
        if state in ("FAILED", "REJECTED"):
            _fail(tenant_id, scan_id, f"the scanner reported: {st.get('error') or state.lower()}")
            return "FAILED"
        if state == "CANCELLED":
            _set(tenant_id, scan_id, status="CANCELLED", finished_at=now_iso())
            return "CANCELLED"
        if state != "COMPLETED":
            return "RUNNING"
        try:
            res = runner.results(token, scan["runner_job_id"])
        except runner.RunnerUnavailable as e:
            _fail(tenant_id, scan_id, f"could not fetch the results: {e}")
            return "FAILED"
        finish(tenant_id, scan_id, res)
        return "COMPLETED"
    except Exception as e:                                             # noqa: BLE001
        logger.error(f"vapt poll failed for scan {scan_id} (tenant {tenant_id}): {e!r}")
        try:
            _fail(tenant_id, scan_id, "internal error while collecting the results", exception=e)
        except Exception:                                              # noqa: BLE001
            pass
        return "FAILED"


def truncated_tools(results: dict) -> list[str]:
    """Tools whose output the runner cut at its size limit (`"truncated": {"nuclei": true}`)."""
    flags = (results or {}).get("truncated") or {}
    return sorted(k for k, v in flags.items() if v) if isinstance(flags, dict) else []


def parse_results(results: dict):
    """Runner results → (items, scanned hosts). ParseError propagates."""
    from api.domain.vuln_parsers import naabu, nuclei, trivy
    tools = (results or {}).get("tools") or {}
    cut = truncated_tools(results)
    items, scanned = [], set()
    for name, parser in (("naabu", naabu.parse), ("nuclei", nuclei.parse), ("trivy", trivy.parse)):
        raw = tools.get(name)
        if not raw:
            continue
        # Only the JSONL tools can lose a partial last line and keep the rest; the runner
        # parses Trivy's single JSON report itself, so a cut one never gets this far.
        if name in cut and name != "trivy":
            parser = functools.partial(parser, truncated=True)
        # Trivy writes one report per image, so a multi-image job sends a list of them.
        for one in (raw if name == "trivy" and isinstance(raw, list) else [raw]):
            if isinstance(one, (dict, list)):
                data = json.dumps(one).encode()
            else:
                data = one.encode("utf-8") if isinstance(one, str) else one
            r = parser(data)
            items += r.items
            scanned |= r.scanned_hosts
    return items, scanned


def finish(tenant_id: str, scan_id: str, results: dict) -> vm.IngestResult | None:
    from api.domain import vuln_reports
    from api.domain.vuln_parsers import ParseError
    from api.core import storage
    try:
        items, scanned = parse_results(results)
    except ParseError as e:
        _fail(tenant_id, scan_id, f"the scanner's output could not be read: {e}")
        return None
    cut = truncated_tools(results)
    s = t("vuln_scans")
    saved: list[str] = []
    try:
        with tenant_scope(tenant_id), engine.begin() as conn:
            scan = dict(conn.execute(select(s).where(s.c.id == scan_id, s.c.tenant_id == tenant_id)
                                     ).mappings().one())
            # Hosts the runner reports as scanned are in scope only if they fall inside the
            # approved targets (a CIDR target covers the hosts found in it).
            covered = set(scan["covered_hosts"] or [])
            covered |= {h for h in scanned if vm.host_in_scope(h, scan["covered_hosts"] or [])}
            conn.execute(update(s).where(s.c.id == scan_id, s.c.tenant_id == tenant_id).values(
                covered_hosts=vm.strip_nul(sorted(covered)),
                tool_versions=vm.strip_nul((results or {}).get("versions") or {})))
            # A truncated scan lost findings with the cut output, so not seeing one proves
            # nothing: closing it as NOT_DETECTED_ON_RESCAN would be wrong.
            res = vm.ingest(conn, tenant_id=tenant_id, scan_id=scan_id, items=items,
                            close_missing=not cut)
            now = now_iso()
            done = {"status": "COMPLETED", "progress_pct": 100, "finished_at": now, "error": None}
            if cut:
                stored = conn.execute(select(s.c.counts).where(
                    s.c.id == scan_id, s.c.tenant_id == tenant_id)).scalar() or {}
                done["counts"] = {**stored, "truncated": cut}
            conn.execute(update(s).where(s.c.id == scan_id, s.c.tenant_id == tenant_id)
                         .values(**done))
            scan = dict(conn.execute(select(s).where(s.c.id == scan_id, s.c.tenant_id == tenant_id)
                                     ).mappings().one())
            pdf = vuln_reports.scan_report_pdf(conn, tenant_id, scan)
            ev_id, _fid = vm.store_report_evidence(
                conn, tenant_id=tenant_id, data=pdf,
                filename=f"vapt-scan-{scan['scan_date'][:10]}-{scan_id[:8]}.pdf",
                mime_type="application/pdf", title=f"Vulnerability scan report · {scan['name']}",
                source_type="BUNDLED_VAPT", connector_type="vapt",
                source_label="Bundled vulnerability scanner", source_ref=f"vuln_scan:{scan_id}",
                member_id=None, saved_keys=saved)
            conn.execute(update(s).where(s.c.id == scan_id, s.c.tenant_id == tenant_id)
                         .values(report_evidence_id=ev_id))
            webhooks.emit(conn, tenant_id=tenant_id, event_type="vulnerability.scan_completed",
                          data={"scan_id": scan_id, "name": scan["name"], "source": "BUNDLED_VAPT",
                                "profile": scan["profile"], "counts": res.counts()})
    except Exception:
        for k in saved:
            storage.delete(k)
        raise
    activity.log(tenant_id=tenant_id, actor_user_id=None, action="vulnerability.scan_completed",
                 entity_type="vuln_scan", entity_id=scan_id,
                 detail={"profile": scan["profile"], **res.counts(),
                         **({"truncated": cut} if cut else {})})
    return res


def cancel(tenant_id: str, scan_id: str, user_id: str | None) -> str:
    """QUEUED/RUNNING → CANCELLED. Raises LookupError / TargetError for the router."""
    s = t("vuln_scans")
    with tenant_scope(tenant_id), engine.begin() as conn:
        scan = conn.execute(select(s).where(s.c.id == scan_id, s.c.tenant_id == tenant_id)
                            ).mappings().first()
        if scan is None:
            raise LookupError("scan not found")
        if scan["status"] not in ("QUEUED", "RUNNING"):
            raise TargetError(f"the scan is already {scan['status'].lower()}")
        job_id = scan["runner_job_id"]
        try:
            _cid, token = runner.token_for(conn, tenant_id)
        except runner.RunnerUnavailable:
            token = None
    if job_id and token:
        try:
            runner.cancel(token, job_id)
        except runner.RunnerUnavailable as e:
            logger.warning(f"vapt cancel of job {job_id} not confirmed by the runner: {e}")
    _set(tenant_id, scan_id, status="CANCELLED", finished_at=now_iso())
    activity.log(tenant_id=tenant_id, actor_user_id=user_id, action="vulnerability.scan_cancelled",
                 entity_type="vuln_scan", entity_id=scan_id)
    return "CANCELLED"


# ── schedules ───────────────────────────────────────────────────────────────────────────

def next_run(after_iso: str, frequency: str) -> str:
    day = after_iso[:10]
    nxt = {"WEEKLY": lambda d: add_days(d, 7), "MONTHLY": lambda d: add_months(d, 1),
           "QUARTERLY": lambda d: add_months(d, 3)}[frequency](day)
    return nxt + after_iso[10:] if len(after_iso) > 10 else nxt


def run_due_schedules_for(conn, tenant_id: str, now: str | None = None) -> list[str]:
    """Queue a scan for every enabled schedule that is due; returns the new scan ids."""
    now = now or now_iso()
    sch, st, vt = t("vuln_scan_schedules"), t("vuln_schedule_targets"), t("vuln_scan_targets")
    due = conn.execute(select(sch).where(sch.c.tenant_id == tenant_id, sch.c.enabled.is_(True),
                                         sch.c.next_run_at <= now)).mappings().all()
    queued = []
    for d in due:
        nxt = d["next_run_at"]
        while nxt <= now:
            nxt = next_run(nxt, d["frequency"])
        conn.execute(update(sch).where(sch.c.id == d["id"], sch.c.tenant_id == tenant_id)
                     .values(next_run_at=nxt, last_run_at=now))
        targets = [dict(r) for r in conn.execute(
            select(vt).join(st, (st.c.target_id == vt.c.id) & (st.c.tenant_id == vt.c.tenant_id))
            .where(st.c.schedule_id == d["id"], st.c.tenant_id == tenant_id,
                   vt.c.enabled.is_(True))).mappings()]
        try:
            queued.append(queue_scan(conn, tenant_id=tenant_id,
                                     name=f"{d['name']} · {now[:10]}", profile=d["profile"],
                                     targets=targets, user_id=d["created_by_user_id"],
                                     schedule_id=d["id"], scope=d.get("scope")))
        except TargetError as e:
            logger.warning(f"schedule {d['id']} (tenant {tenant_id}) skipped: {e}")
    return queued


def pending_scans(conn, tenant_id: str) -> tuple[list[str], list[str]]:
    """(QUEUED bundled scans to submit, RUNNING ones to poll)."""
    s = t("vuln_scans")
    rows = conn.execute(select(s.c.id, s.c.status, s.c.runner_job_id).where(
        s.c.tenant_id == tenant_id, s.c.source == "BUNDLED_VAPT",
        s.c.status.in_(("QUEUED", "RUNNING"))).order_by(s.c.created_at)).mappings().all()
    return ([r["id"] for r in rows if r["status"] == "QUEUED"],
            [r["id"] for r in rows if r["status"] == "RUNNING" and r["runner_job_id"]])
