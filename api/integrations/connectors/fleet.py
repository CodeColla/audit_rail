"""Fleet + osquery host compliance connector (#56). Setup for admins: _docker/AGENT.md.

Two modes, one code path:

  • BUNDLED — the headless Fleet of compose profile `agent`, on an internal Docker network
    (FLEET_INTERNAL_URL). Never created through the generic Connect form: "Enable bundled Fleet"
    (POST /api/servers/bundled/enable, api/domain/servers.py) pairs it and generates every
    credential. Offered only when FLEET_INTERNAL_URL is set and only to the one organisation
    the install is bound to: free Fleet has no teams, so one Fleet cannot be shared.
  • EXTERNAL — a customer's own Fleet: its URL and an API-only user's token.

AuditRail speaks only Fleet's REST API, never its MySQL, and never links to Fleet's UI.

Sync, per run (no DB transaction is open during any HTTP call):
  1. apply the AuditRail query and policy packs (idempotent, by name; `apply_packs`), then, on
     the BUNDLED Fleet only, the organisation's custom checks (`apply_custom_checks`, #92);
  2. page through /api/v1/fleet/hosts → integration_hosts;
  3. per host, /api/v1/fleet/hosts/{id} → policy results → host_check_results, and software
     vulnerabilities → #69's vulnerability register through its frozen `ingest()` contract
     (skipped cleanly while #69 is not installed);
  4. query reports → per-host `fleet.host_report` objects and the eight dated evidence keys.

Evidence payloads are deterministic (sorted, no fetch timestamps), so an unchanged fleet
re-syncs without writing a new snapshot.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import uuid
from typing import Any

from api.domain import custom_checks as cc
from api.domain import fleet_packs as packs
from api.domain import host_kinds
from api.integrations.base import BaseConnector, ConnectorError, SyncContext, TestResult
from api.integrations.registry import ConnectorType, EvidenceKey, Field

API = "/api/v1/fleet"
PER_PAGE = 100
MAX_HOST_PAGES = 200
#: Fields only the bundled pairing step writes. Never shown on the Connect form.
_HIDDEN = ("_bundled_only", ("1",))


def _bundled_available(tenant_id: str) -> bool:
    from api.domain import servers
    return servers.bundled_available(tenant_id)


TYPE = ConnectorType(
    key="fleet",
    display_name="Fleet (osquery)",
    category="BUNDLED_TOOL",
    description="Server inventory, CIS-lite hardening, OS and patch state, host CVEs, local "
                "admins and sudoers, failed logins, file-integrity hashes, listening ports and "
                "antivirus status from osquery agents, through Fleet's API.",
    modes=("BUNDLED", "EXTERNAL"),
    base_url_required=True,
    credential_fields=(
        Field("api_token", "API token", type="password", required=True, secret=True,
              help="The token of an API-only Fleet user (fleetctl user create --api-only). "
                   "Admin or maintainer role lets AuditRail apply its query packs; observer "
                   "is enough to read.", placeholder="Fleet API token"),
        Field("enroll_secret", "Enroll secret", type="password", secret=True, show_when=_HIDDEN),
        Field("builder_token", "Package builder token", type="password", secret=True,
              show_when=_HIDDEN),
        Field("admin_password", "Fleet setup admin password", type="password", secret=True,
              show_when=_HIDDEN),
    ),
    config_fields=(
        Field("apply_packs", "Apply AuditRail's query and policy packs", type="checkbox",
              default=True,
              help="Creates or updates queries and policies named \"AuditRail · …\" in Fleet on "
                   "every sync. Leave off to read only what your Fleet already runs."),
        Field("server_url", "Agent enrolment URL", show_when=_HIDDEN),
        Field("lan_host", "LAN host names", show_when=_HIDDEN),
        Field("agent_ca_pem", "Agent CA certificate", type="textarea", show_when=_HIDDEN),
        Field("gateway_cert_not_after", "Gateway certificate valid until", show_when=_HIDDEN),
    ),
    evidence_keys=(
        EvidenceKey("fleet.host_inventory", "Server inventory (Fleet)",
                    "Every enrolled host: OS, version, agent versions and host CVE counts.",
                    suggested_control_codes=("VP 6.a",), freshness_days=90),
        EvidenceKey("fleet.cis_posture", "CIS-lite hardening results",
                    "Pass/fail of AuditRail's hardening policies on every host.",
                    suggested_control_codes=("VP 4.a",), freshness_days=90),
        EvidenceKey("fleet.os_patch_state", "OS and patch state",
                    "OS releases, installed hotfixes, automatic-update policy and CVEs per host.",
                    suggested_control_codes=("VP 3.a", "VP 6.a"), freshness_days=90),
        EvidenceKey("fleet.users_sudoers", "Local users, admins and sudoers",
                    "Interactive accounts, administrator group members and sudoers rules.",
                    suggested_control_codes=("AM 5.a",), freshness_days=90),
        EvidenceKey("fleet.failed_logins", "Failed logins",
                    "Failed SSH/PAM logins (best-effort on Linux) and Windows event 4625.",
                    suggested_control_codes=("LM 1.a", "LM 4.a"), freshness_days=90),
        EvidenceKey("fleet.fim_hashes", "File-integrity hashes",
                    "Daily SHA-256 of authentication and remote-access configuration files.",
                    suggested_control_codes=("VP 4.a", "LM 1.a"), freshness_days=90),
        EvidenceKey("fleet.listening_ports", "Listening ports",
                    "Every port listening on a non-loopback address, with its process.",
                    suggested_control_codes=("NI 2.a", "NI 3.a"), freshness_days=90),
        EvidenceKey("fleet.av_status", "Antivirus status",
                    "Antivirus / EDR presence, state and signature freshness per host.",
                    suggested_control_codes=("VP 4.a",), freshness_days=90),
    ),
    object_types=("fleet.host", "fleet.host_report", "fleet.host_cves", "fleet.meta"),
    emits_hosts=True,
    # 15 minutes refreshes online status and the latest results; Fleet itself still evaluates
    # policies about hourly and report queries daily (fleet_packs.QUERY_INTERVAL_SECONDS).
    min_interval_minutes=15,
    default_interval_minutes=1440,
    setup_steps=(
        "Bundled: start the agent profile (docker compose --profile agent up -d), then use "
        "\"Enable bundled Fleet\". AuditRail pairs it and creates every credential itself.",
        "Your own Fleet: create an API-only user (fleetctl user create --api-only "
        "--global-role maintainer) and paste its token with your Fleet server URL.",
        "Enrol servers from Security → Servers → Add server.",
    ),
    docs_path="_docker/AGENT.md",
    bundled_available=_bundled_available,
    bundled_setup_path="/api/servers/bundled/enable",
)


# ── small helpers ──────────────────────────────────────────────────────────────────────

def _iso(value: Any) -> str | None:
    """Fleet's RFC 3339 times (`2026-12-24T10:11:12.123456Z`) → iso_ts seconds."""
    if not value or not isinstance(value, str) or value.startswith("0001-"):
        return None
    try:
        d = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_STATUS = {"online": "ONLINE", "new": "ONLINE", "offline": "OFFLINE", "missing": "OFFLINE",
           "mia": "OFFLINE"}


def severity_for(cvss: Any) -> str:
    """CVSS → the register's band. Free Fleet carries no score (CVSS is Premium), so an
    unscored CVE is MEDIUM: never silently INFO, never inflated to CRITICAL."""
    try:
        score = float(cvss)
    except (TypeError, ValueError):
        return "MEDIUM"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW" if score > 0 else "INFO"


def authenticate(http, token: str) -> None:
    http.headers["Authorization"] = f"Bearer {token}"
    http.headers["Accept"] = "application/json"
    http.headers["User-Agent"] = "AuditRail-Integrations"


def _json(resp, endpoint: str) -> dict:
    try:
        data = resp.json()
    except ValueError:
        raise ConnectorError("PARSE", f"the response from {endpoint} was not JSON",
                             endpoint=endpoint) from None
    if not isinstance(data, dict):
        raise ConnectorError("PARSE", f"unexpected response from {endpoint}", endpoint=endpoint)
    return data


# ── packs ──────────────────────────────────────────────────────────────────────────────

def apply_packs(http) -> dict:
    """Create or update every AuditRail policy and query in Fleet. Idempotent: matched by
    name, rewritten only when its SQL or settings differ, never duplicated. An item carrying
    the AuditRail name prefix that the pack no longer has (renamed or dropped in a release) is
    deleted, so it stops producing results; anything else in Fleet is left alone. Returns
    {policy_name: id}, {query_name: id} and counts."""
    out = {"policies": {}, "queries": {}, "created": 0, "updated": 0, "retired": 0}
    existing = {p.get("name"): p for p in _json(http.get(f"{API}/global/policies"),
                                                f"{API}/global/policies").get("policies") or []
                if isinstance(p, dict)}
    for p in packs.POLICIES:
        want = packs.policy_payload(p)
        have = existing.get(p.fleet_name)
        if have is None:
            resp = _json(http.request("POST", f"{API}/global/policies", json=want),
                         f"{API}/global/policies")
            out["policies"][p.fleet_name] = (resp.get("policy") or {}).get("id")
            out["created"] += 1
            continue
        out["policies"][p.fleet_name] = have.get("id")
        if any(have.get(k) != want[k] for k in ("query", "platform", "description", "resolution")):
            http.request("PATCH", f"{API}/global/policies/{have['id']}",
                         json={k: want[k] for k in ("query", "platform", "description",
                                                    "resolution")})
            out["updated"] += 1
    stale = [p["id"] for name, p in existing.items()
             if (name or "").startswith(packs.NAME_PREFIX) and name not in packs.POLICY_BY_NAME]
    if stale:
        http.request("POST", f"{API}/global/policies/delete", json={"ids": stale})
        out["retired"] += len(stale)

    existing_q = {q.get("name"): q for q in _json(
        http.get(f"{API}/queries", params={"per_page": 1000}), f"{API}/queries"
    ).get("queries") or [] if isinstance(q, dict)}
    for q in packs.QUERIES:
        want = packs.query_payload(q)
        have = existing_q.get(q.fleet_name)
        if have is None:
            resp = _json(http.request("POST", f"{API}/queries", json=want), f"{API}/queries")
            out["queries"][q.fleet_name] = (resp.get("query") or {}).get("id")
            out["created"] += 1
            continue
        out["queries"][q.fleet_name] = have.get("id")
        if any(have.get(k) != want[k] for k in ("query", "platform", "interval", "logging")):
            http.request("PATCH", f"{API}/queries/{have['id']}",
                         json={k: want[k] for k in ("query", "platform", "interval", "logging",
                                                    "discard_data")})
            out["updated"] += 1
    stale_q = [q["id"] for name, q in existing_q.items()
               if (name or "").startswith(packs.NAME_PREFIX) and name not in packs.QUERY_BY_NAME]
    if stale_q:
        http.request("POST", f"{API}/queries/delete", json={"ids": stale_q})
        out["retired"] += len(stale_q)
    return out


# ── custom checks (#92) ─────────────────────────────────────────────────────────────────

def apply_custom_checks(http, checks: list[dict]) -> dict:
    """Reconcile the organisation's custom checks (`custom_checks.for_sync`) with Fleet's global
    policies named `custom_checks.CUSTOM_PREFIX + slug`: create the missing, rewrite the changed,
    delete those whose check is disabled, deleted or gone. Only names with that prefix are ever
    touched, so AuditRail's pack ("AuditRail · …") and the customer's own policies are safe, and
    apply_packs (whose stale filter is "AuditRail · ") never deletes these. One check Fleet
    refuses is recorded against that check and the others still go. Returns
    {policies: {check id: policy id}, errors: {check id: message}, created, updated, removed}."""
    endpoint = f"{API}/global/policies"
    out = {"policies": {}, "errors": {}, "created": 0, "updated": 0, "removed": 0,
           "delete_failed": False}

    def current() -> dict:
        return {p.get("name"): p for p in _json(http.get(endpoint), endpoint).get("policies") or []
                if isinstance(p, dict) and (p.get("name") or "").startswith(cc.CUSTOM_PREFIX)}

    existing = current()
    want = {cc.fleet_name(c["slug"]): c for c in checks if c["active"]}
    fields = ("query", "platform", "description", "resolution")
    for name in sorted(want):
        c = want[name]
        payload = cc.policy_payload(c)
        try:
            have = existing.get(name)
            if have is None:
                resp = http.request("POST", endpoint, json=payload, ok=(409,))
                if resp.status_code != 409:
                    out["policies"][c["id"]] = (_json(resp, endpoint).get("policy") or {}).get("id")
                    out["created"] += 1
                    continue
                # A concurrent push (the 15-minute sync and "Push now") created it a moment ago.
                have = current().get(name)
                if have is None:
                    raise ConnectorError("HTTP", "Fleet refused the policy name as taken but does "
                                                 "not list it", endpoint=endpoint)
            out["policies"][c["id"]] = have.get("id")
            if any(have.get(k) != payload[k] for k in fields):
                http.request("PATCH", f"{endpoint}/{have['id']}", json={k: payload[k] for k in fields})
                out["updated"] += 1
        except ConnectorError as e:
            if e.kind in ("AUTH", "RATE_LIMIT"):
                raise
            out["errors"][c["id"]] = e.message
            out["policies"].pop(c["id"], None)
    stale = sorted(p["id"] for name, p in existing.items() if name not in want and p.get("id") is not None)
    if stale:
        try:
            http.request("POST", f"{endpoint}/delete", json={"ids": stale})
            out["removed"] += len(stale)
        except ConnectorError as e:
            if e.kind in ("AUTH", "RATE_LIMIT"):
                raise
            out["delete_failed"] = True
    return out


def _existing_pack_ids(http) -> dict:
    """Read-only twin of apply_packs: the ids of whatever AuditRail items already exist."""
    out = {"policies": {}, "queries": {}, "created": 0, "updated": 0, "retired": 0}
    for p in _json(http.get(f"{API}/global/policies"), f"{API}/global/policies").get("policies") or []:
        if isinstance(p, dict) and p.get("name") in packs.POLICY_BY_NAME:
            out["policies"][p["name"]] = p.get("id")
    for q in _json(http.get(f"{API}/queries", params={"per_page": 1000}),
                   f"{API}/queries").get("queries") or []:
        if isinstance(q, dict) and q.get("name") in packs.QUERY_BY_NAME:
            out["queries"][q["name"]] = q.get("id")
    return out


# ── the connector ──────────────────────────────────────────────────────────────────────

class Connector(BaseConnector):
    def validate(self, *, config: dict, credentials: dict, creating: bool) -> list[str]:
        return [] if credentials.get("api_token") else ["the Fleet API token is required"]

    def _auth(self, ctx: SyncContext) -> None:
        token = (ctx.credentials.get("api_token") or "").strip()
        if not token:
            raise ConnectorError("CONFIG", "no Fleet API token is stored")
        authenticate(ctx.http, token)

    def test(self, ctx: SyncContext) -> TestResult:
        self._auth(ctx)
        me = _json(ctx.http.get(f"{API}/me"), f"{API}/me").get("user") or {}
        version = _json(ctx.http.get(f"{API}/version"), f"{API}/version").get("version")
        role = me.get("global_role") or "no global role"
        return TestResult(True, f"Connected to Fleet {version or ''} as {me.get('email') or 'API user'} "
                                f"({role})".replace("  ", " "),
                          {"fleet_version": version, "global_role": me.get("global_role")})

    # ── sync ────────────────────────────────────────────────────────────────────────────

    def _hosts(self, ctx: SyncContext) -> list[dict]:
        hosts: list[dict] = []
        for page in range(MAX_HOST_PAGES):
            data = _json(ctx.http.get(f"{API}/hosts", params={
                "page": page, "per_page": PER_PAGE, "order_key": "id",
                "order_direction": "asc"}), f"{API}/hosts")
            batch = [h for h in data.get("hosts") or [] if isinstance(h, dict) and "id" in h]
            hosts.extend(batch)
            if len(batch) < PER_PAGE:
                break
        return hosts

    def _report(self, ctx: SyncContext, query_id) -> tuple[list[dict], bool]:
        endpoint = f"{API}/queries/{{id}}/report"
        try:
            data = _json(ctx.http.get(f"{API}/queries/{query_id}/report"), endpoint)
        except ConnectorError as e:
            if e.kind == "RATE_LIMIT":
                raise
            ctx.error(e.kind, f"could not read a query report: {e.message}",
                      http_status=e.http_status, endpoint=endpoint)
            return [], False
        rows = [r for r in data.get("results") or [] if isinstance(r, dict)]
        return rows, bool(data.get("report_clipped"))

    def sync(self, ctx: SyncContext) -> None:
        self._auth(ctx)
        http = ctx.http
        version = None
        try:
            version = _json(http.get(f"{API}/version"), f"{API}/version").get("version")
        except ConnectorError as e:
            if e.kind in ("AUTH", "RATE_LIMIT"):
                raise
        if ctx.config.get("apply_packs", True) is not False:
            try:
                applied = apply_packs(http)
            except ConnectorError as e:
                if e.kind == "RATE_LIMIT":
                    raise
                ctx.error(e.kind, f"could not apply the AuditRail packs: {e.message} — reading "
                                  "what Fleet already has", http_status=e.http_status,
                          endpoint=e.endpoint)
                applied = _existing_pack_ids(http)
        else:
            applied = _existing_pack_ids(http)
        custom = self._apply_custom(ctx)                            # [1.6.0 #92]

        hosts = self._hosts(ctx)
        by_id: dict[str, dict] = {}
        checks: dict[str, list[dict]] = {}
        vulns: dict[str, dict[str, dict]] = {}       # host id → cve → item
        for h in sorted(hosts, key=lambda x: int(x["id"]) if str(x["id"]).isdigit() else 0):
            hid = str(h["id"])
            name = h.get("display_name") or h.get("computer_name") or h.get("hostname") or hid
            ips = [ip for ip in (h.get("primary_ip"),) if ip]
            kind = host_kinds.detect(h.get("platform"), h.get("os_version"),
                                     h.get("chassis_type") or h.get("chassis"))
            ctx.upsert_host(hid, hostname=name, ip_addresses=ips, host_kind=kind,
                            os_name=(h.get("os_version") or "").rsplit(" ", 1)[0] or h.get("platform"),
                            os_version=h.get("os_version"), platform=h.get("platform"),
                            agent_name="orbit" if h.get("orbit_version") else "osquery",
                            agent_version=h.get("orbit_version") or h.get("osquery_version"),
                            status=_STATUS.get(str(h.get("status") or "").lower(), "NEVER_SEEN"),
                            last_seen_at=_iso(h.get("seen_time")))
            try:
                detail = _json(http.get(f"{API}/hosts/{hid}"), f"{API}/hosts/{{id}}").get("host") or {}
            except ConnectorError as e:
                if e.kind in ("AUTH", "RATE_LIMIT"):
                    raise
                ctx.error(e.kind, f"could not read host {name}: {e.message}",
                          http_status=e.http_status, endpoint=f"{API}/hosts/{{id}}")
                detail = {}
            info = {"hostname": name, "platform": h.get("platform"),
                    "family": packs.platform_family(h.get("platform")),
                    "os_version": h.get("os_version"), "primary_ip": h.get("primary_ip"),
                    "osquery_version": h.get("osquery_version"),
                    "orbit_version": h.get("orbit_version"),
                    "hardware_serial": h.get("hardware_serial") or None,
                    "status": _STATUS.get(str(h.get("status") or "").lower(), "NEVER_SEEN")}
            by_id[hid] = info
            checks[hid] = []
            for pol in detail.get("policies") or []:
                if not isinstance(pol, dict) or not pol.get("name"):
                    continue
                ours = packs.POLICY_BY_NAME.get(pol["name"])
                response = str(pol.get("response") or "").lower()
                result = {"pass": "PASS", "fail": "FAIL"}.get(response, "UNKNOWN")
                if custom is not None and pol["name"].startswith(cc.CUSTOM_PREFIX):
                    mine = custom.get(pol["name"])
                    if mine is not None:                            # [1.6.0 #92] custom.<slug>
                        key = cc.check_key(mine["slug"])
                        ctx.record_check(hid, key, mine["name"], result, category="OTHER",
                                         detail={"source": "fleet", "policy_id": pol.get("id"),
                                                 "custom": True, "severity": mine["severity"],
                                                 "resolution": mine.get("resolution")})
                        checks[hid].append({"key": key, "name": mine["name"],
                                            "category": "OTHER", "result": result})
                    # A custom policy no live check owns is being removed; it is no one's result.
                    continue
                key = ours.key if ours else f"fleet.policy.{pol.get('id')}"
                category = ours.category if ours else "OTHER"
                ctx.record_check(hid, key, ours.name if ours else pol["name"], result,
                                 category=category,
                                 detail={"source": "fleet", "policy_id": pol.get("id"),
                                         "resolution": ours.resolution if ours else
                                         pol.get("resolution")})
                checks[hid].append({"key": key, "name": ours.name if ours else pol["name"],
                                    "category": category, "result": result})
            for sw in detail.get("software") or []:
                if not isinstance(sw, dict):
                    continue
                for v in sw.get("vulnerabilities") or []:
                    cve = str((v or {}).get("cve") or "").strip().upper()
                    if not cve.startswith("CVE-"):
                        continue
                    item = vulns.setdefault(hid, {}).setdefault(cve, {
                        "cve": cve, "cvss_score": v.get("cvss_score"),
                        "cve_published": v.get("cve_published"), "software": []})
                    item["software"].append(f"{sw.get('name')} {sw.get('version') or ''}".strip())
                    if item["cvss_score"] is None and v.get("cvss_score") is not None:
                        item["cvss_score"] = v.get("cvss_score")
            ctx.emit_object("fleet.host", hid, {k: v for k, v in info.items() if k != "status"},
                            display_name=name)
            host_cves = sorted(vulns.get(hid, {}).values(), key=lambda x: x["cve"])
            for c in host_cves:
                c["software"] = sorted(set(c["software"]))
            ctx.emit_object("fleet.host_cves", hid, {"cves": host_cves}, display_name=name)

        reports: dict[str, dict[str, list]] = {}     # evidence key → host id → rows
        clipped: list[str] = []
        for q in packs.QUERIES:
            qid = applied["queries"].get(q.fleet_name)
            if qid is None:
                continue
            rows, was_clipped = self._report(ctx, qid)
            if was_clipped:
                clipped.append(q.name)
            for r in rows:
                hid = str(r.get("host_id"))
                if hid not in by_id:
                    continue
                cols = r.get("columns") if isinstance(r.get("columns"), dict) else {}
                reports.setdefault(q.evidence_key, {}).setdefault(hid, []).append(
                    {k: ("" if v is None else str(v)) for k, v in sorted(cols.items())})
        if clipped:
            ctx.error("PARSE", "Fleet clipped the report of " + ", ".join(clipped) +
                      " at its row limit; the evidence holds the rows Fleet kept",
                      endpoint=f"{API}/queries/{{id}}/report")
        for key, per_host in reports.items():
            for hid, rows in per_host.items():
                rows.sort(key=lambda d: tuple(sorted(d.items())))
                ctx.emit_object("fleet.host_report", f"{hid}:{key}", {"evidence_key": key,
                                "rows": rows}, display_name=by_id[hid]["hostname"])

        cve_dates = sorted(c["cve_published"][:10] for hv in vulns.values() for c in hv.values()
                           if isinstance(c.get("cve_published"), str) and c["cve_published"])
        ctx.emit_object("fleet.meta", "server", {
            "fleet_version": version, "policies": len(applied["policies"]),
            "queries": len(applied["queries"]), "cve_data_as_of": cve_dates[-1] if cve_dates else None})
        self._emit_evidence(ctx, by_id, checks, vulns, reports)
        self._ingest_vulnerabilities(ctx, by_id, vulns)

    def _apply_custom(self, ctx: SyncContext) -> dict | None:
        """Push the organisation's custom checks (#92), bundled Fleet only (Decision 7): an
        external Fleet stays read-only. Returns {Fleet policy name: check} for the checks whose
        results this sync should map, or None when this is not the bundled Fleet. The database is
        read and written in short transactions of their own; none is open during the HTTP calls."""
        if ctx.connector.get("mode") != "BUNDLED":
            return None
        tid = ctx.connector["tenant_id"]
        checks = cc.for_sync(tid)
        if not checks:
            return {}
        try:
            outcome = apply_custom_checks(ctx.http, checks)
        except ConnectorError as e:
            if e.kind in ("AUTH", "RATE_LIMIT"):
                raise
            ctx.error(e.kind, f"could not push the custom checks: {e.message}",
                      http_status=e.http_status, endpoint=e.endpoint)
            cc.record_sync(tid, checks, None, f"the push to Fleet failed: {e.message}")
            return {cc.fleet_name(c["slug"]): c for c in checks if c["active"] and c["fleet_policy_id"]}
        for cid, msg in outcome["errors"].items():
            ctx.error("HTTP", f"Fleet refused a custom check: {msg}", endpoint=f"{API}/global/policies")
        if outcome["delete_failed"]:
            ctx.error("HTTP", "could not remove disabled custom checks from Fleet; the next sync "
                              "tries again", endpoint=f"{API}/global/policies/delete")
        cc.record_sync(tid, checks, outcome)
        return {cc.fleet_name(c["slug"]): c for c in checks
                if c["active"] and outcome["policies"].get(c["id"]) is not None}

    # ── evidence ───────────────────────────────────────────────────────────────────────

    def _emit_evidence(self, ctx, by_id, checks, vulns, reports) -> None:
        order = sorted(by_id, key=lambda i: (by_id[i]["hostname"].lower(), i))
        ref = ctx.connector.get("base_url") or ""

        def counts(hid):
            out = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
            for c in vulns.get(hid, {}).values():
                out[severity_for(c.get("cvss_score"))] += 1
            return out

        inventory = [{**{k: by_id[h][k] for k in ("hostname", "platform", "os_version",
                                                   "primary_ip", "osquery_version",
                                                   "orbit_version", "hardware_serial")},
                      "host_id": h, "cves": counts(h)} for h in order]
        ctx.emit_evidence("fleet.host_inventory", {"count": len(inventory), "hosts": inventory},
                          summary={"hosts": len(inventory),
                                   "online": sum(1 for h in order if by_id[h]["status"] == "ONLINE"),
                                   "with_cves": sum(1 for h in order if vulns.get(h))},
                          source_ref=f"{ref}{API}/hosts")

        def check_payload(categories):
            hosts, failing = [], 0
            for h in order:
                rows = sorted((c for c in checks.get(h, []) if c["category"] in categories),
                              key=lambda c: c["key"])
                if not rows:
                    continue
                failed = [c["key"] for c in rows if c["result"] == "FAIL"]
                failing += bool(failed)
                hosts.append({"hostname": by_id[h]["hostname"], "host_id": h,
                              "checks": [{k: c[k] for k in ("key", "name", "result")} for c in rows]})
            return hosts, failing

        cis_hosts, cis_failing = check_payload(("CIS",))
        ctx.emit_evidence("fleet.cis_posture", {"hosts": cis_hosts},
                          summary={"hosts": len(cis_hosts), "hosts_failing": cis_failing,
                                   "checks_failed": sum(1 for h in cis_hosts for c in h["checks"]
                                                        if c["result"] == "FAIL")},
                          source_ref=f"{ref}{API}/global/policies")

        def with_reports(key, categories=()):
            out = []
            check_rows = {h["host_id"]: h["checks"] for h in check_payload(categories)[0]} \
                if categories else {}
            for h in order:
                rows = reports.get(key, {}).get(h, [])
                if not rows and h not in check_rows:
                    continue
                entry = {"hostname": by_id[h]["hostname"], "host_id": h, "rows": rows}
                if categories:
                    entry["checks"] = check_rows.get(h, [])
                out.append(entry)
            return out

        patch = with_reports("fleet.os_patch_state", ("PATCH",))
        patch_by_host = {e["host_id"]: e for e in patch}
        patch_hosts = []
        for h in order:
            e = patch_by_host.get(h, {"hostname": by_id[h]["hostname"], "host_id": h, "rows": [],
                                      "checks": []})
            patch_hosts.append({**e, "os_version": by_id[h]["os_version"],
                                "cves": sorted(vulns.get(h, {}))})
        ctx.emit_evidence("fleet.os_patch_state", {"hosts": patch_hosts},
                          summary={"hosts": len(patch_hosts),
                                   "cves": sum(len(vulns.get(h, {})) for h in order),
                                   "critical": sum(counts(h)["CRITICAL"] for h in order)},
                          source_ref=f"{ref}{API}/hosts/{{id}}")
        for key, cats, label in (("fleet.users_sudoers", ("USERS",), "accounts"),
                                 ("fleet.failed_logins", (), "events"),
                                 ("fleet.fim_hashes", (), "files"),
                                 ("fleet.listening_ports", ("PORTS",), "ports"),
                                 ("fleet.av_status", ("AV",), "products")):
            entries = with_reports(key, cats)
            summary = {"hosts": len(entries), label: sum(len(e["rows"]) for e in entries)}
            if cats:
                summary["hosts_failing"] = sum(1 for e in entries
                                               if any(c["result"] == "FAIL" for c in e.get("checks", [])))
            ctx.emit_evidence(key, {"hosts": entries}, summary=summary,
                              source_ref=f"{ref}{API}/queries/{{id}}/report")

    # ── host CVEs → #69 ──────────────────────────────────────────────────────────────────

    def _ingest_vulnerabilities(self, ctx: SyncContext, by_id: dict, vulns: dict) -> None:
        """Hand host CVEs to the vulnerability register through #69's frozen contract,
        `vulnerabilities.ingest(conn, *, tenant_id, scan_id, items)`. Guarded: until #69 is
        installed this is a no-op, and a failure here is a PARTIAL sync, never a lost one."""
        try:
            from api.domain import vulnerabilities  # noqa: PLC0415 — optional until #69 lands
        except ImportError:
            return
        if not any(vulns.values()):
            return
        from sqlalchemy import select

        from api.core.database import engine, t, tenant_scope
        tid, cid = ctx.connector["tenant_id"], ctx.connector["id"]
        # Hosts are written in batches; the register links each CVE to its integration host,
        # so the pending batch must be in the database before the ids are read.
        if ctx._flush is not None:
            ctx._flush(ctx)
        accepted = {f.name for f in dataclasses.fields(vulnerabilities.VulnItem)}
        try:
            with tenant_scope(tid), engine.begin() as conn:
                ih = t("integration_hosts")
                host_ids = dict(conn.execute(select(ih.c.external_id, ih.c.id).where(
                    ih.c.connector_id == cid, ih.c.tenant_id == tid)).all())
                items = []
                for hid in sorted(vulns):
                    host = by_id.get(hid) or {}
                    for cve in sorted(vulns[hid]):
                        v = vulns[hid][cve]
                        sw = ", ".join(v["software"])
                        values = dict(
                            title=f"{cve} in {sw}" if sw else cve,
                            severity=severity_for(v.get("cvss_score")), rule_source="fleet",
                            rule_id=cve, cve_ids=[cve],
                            cvss_score=float(v["cvss_score"]) if v.get("cvss_score") is not None else None,
                            cvss_vector=None, host=host.get("hostname"),
                            ip_address=host.get("primary_ip"), port=None, protocol=None, url=None,
                            description=f"Installed software affected: {sw}." if sw else None,
                            remediation="Update the affected package from your internal mirror.",
                            raw_excerpt=None, integration_host_id=host_ids.get(hid))
                        items.append(vulnerabilities.VulnItem(
                            **{k: val for k, val in values.items() if k in accepted}))
                scan_id = _vuln_scan(conn, vulnerabilities, tid, cid, ctx.connector.get("name"),
                                     len(items))
                vulnerabilities.ingest(conn, tenant_id=tid, scan_id=scan_id, items=items)
                # #69's create_scan opens the row as RUNNING; the sync's ingest is done now.
                from sqlalchemy import update

                from api.core.util import now_iso
                vs = t("vuln_scans")
                conn.execute(update(vs).where(vs.c.id == scan_id, vs.c.tenant_id == tid,
                                              vs.c.status.in_(("QUEUED", "RUNNING")))
                             .values(status="COMPLETED", progress_pct=100, finished_at=now_iso()))
        except Exception as e:  # noqa: BLE001 — the register is a consumer; the sync stands
            ctx.log.error(f"vulnerability ingest failed: {e!r}")
            ctx.error("INTERNAL", "host CVEs could not be added to the vulnerability register "
                                  "— see the server log")


def _vuln_scan(conn, vulnerabilities, tenant_id: str, connector_id: str, name: str | None,
               n_items: int) -> str:
    """One `vuln_scans` row (source FLEET) per sync, so a CVE fixed since the last sync is
    closed by #69's rescan rule. Uses #69's helper when it offers one."""
    for helper in ("ensure_scan", "create_scan", "start_scan"):
        fn = getattr(vulnerabilities, helper, None)
        if callable(fn):
            return fn(conn, tenant_id=tenant_id, source="FLEET", connector_id=connector_id,
                      name=f"Fleet host CVEs · {name or 'Fleet'}")
    from sqlalchemy import insert

    from api.core.database import t
    from api.core.util import now_iso, today_iso
    sid, now = str(uuid.uuid4()), now_iso()
    conn.execute(insert(t("vuln_scans")).values(
        id=sid, tenant_id=tenant_id, name=f"Fleet host CVEs · {name or 'Fleet'}", source="FLEET",
        connector_id=connector_id, status="COMPLETED", scan_date=today_iso(), started_at=now,
        finished_at=now, external_scan_id=f"fleet:{connector_id}:{now}:{sid[:8]}",
        counts={"items": n_items}))
    return sid
