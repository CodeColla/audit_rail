"""Wazuh connector (#70). Setup for admins: wazuh.md next to this file.

Wazuh has two APIs and this connector needs both:
- the **manager** API (`https://<manager>:55000`): agents, SCA (CIS) results, FIM databases.
  Username/password → `POST /security/user/authenticate` → a JWT that lives 900 s; it is
  refreshed before it expires and once more on a 401.
- the **indexer** (`https://<indexer>:9200`, OpenSearch): alerts. The manager API does not
  serve alerts; they live in `wazuh-alerts-*`. Basic auth, queried with `size: 0`
  aggregations only, so no alert body ever leaves the indexer.

The indexer gets its own `IntegrationHttp`, built with the connection's TLS options and run
through the same SSRF guard as the manager URL (and checked when the connection is saved).

Read-only; every evidence payload is deterministic apart from the alert counts themselves
(no timestamps, no keep-alive times, sorted lists), so an unchanged estate does not churn
snapshots.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import time
from urllib.parse import quote, urlsplit

from api.integrations.base import BaseConnector, ConnectorError, SyncContext, TestResult
from api.integrations.http import IntegrationHttp, check_target, parse_json
from api.integrations.registry import ConnectorType, EvidenceKey, Field

AUTH_PATH = "/security/user/authenticate"
#: The JWT lives 900 s; refresh a minute early rather than wait for the 401.
TOKEN_REFRESH_SECONDS = 840
PAGE = 500
DEFAULT_PATTERN = "wazuh-alerts-*"
DEFAULT_MAX_AGENTS = 1000
DEFAULT_SCA_PASS = 80
_AGENT_FIELDS = ("id,name,ip,os.name,os.version,os.platform,version,status,lastKeepAlive,"
                 "node_name,group")
_STATUS = {"active": "ONLINE", "disconnected": "OFFLINE", "never_connected": "NEVER_SEEN",
           "pending": "NEVER_SEEN"}
LEVEL_BANDS = (("critical", 12, None), ("high", 8, 12), ("medium", 4, 8), ("low", None, 4))
#: rule.groups that put an alert in a category tile. Wazuh's own ruleset tags every FIM alert
#: `syscheck`, every rootcheck/anti-malware hit `rootcheck` (plus `virustotal` / `malware`
#: for those integrations), and Suricata/IDS decoders `ids` / `suricata`.
CATEGORIES = {
    "fim": ("syscheck",),
    "auth_failed": ("authentication_failed", "authentication_failures",
                    "win_authentication_failed"),
    "auth_success": ("authentication_success",),
    "malware": ("rootcheck", "virustotal", "malware"),
    "ids": ("ids", "suricata"),
}
WINDOWS = (("24h", "now-24h"), ("7d", "now-7d"))
#: Patched by tests (never patch `time.monotonic` itself: httpx and loguru use it too).
CLOCK = time.monotonic

TYPE = ConnectorType(
    key="wazuh",
    display_name="Wazuh",
    category="BYO_TOOL",
    description="Agent inventory and coverage, CIS (SCA) scores, file-integrity monitoring and "
                "alert summaries (authentication, malware, IDS) from your own Wazuh manager "
                "and indexer.",
    modes=("EXTERNAL",),
    base_url_required=True,
    credential_fields=(
        Field("manager_username", "Manager API username", required=True,
              placeholder="auditrail-ro",
              help="A Wazuh API user with a read-only role (agents, SCA and syscheck read)."),
        Field("manager_password", "Manager API password", type="password", required=True,
              secret=True),
        Field("indexer_username", "Indexer username", required=True, placeholder="auditrail-ro",
              help="An indexer (OpenSearch) user that can read the alerts index pattern."),
        Field("indexer_password", "Indexer password", type="password", required=True,
              secret=True),
    ),
    config_fields=(
        Field("indexer_url", "Indexer URL", type="url", required=True,
              placeholder="https://wazuh-indexer.example.com:9200",
              help="Alerts live in the indexer, not the manager API. Uses the TLS options "
                   "below as well."),
        Field("alert_index_pattern", "Alert index pattern", default=DEFAULT_PATTERN,
              placeholder=DEFAULT_PATTERN),
        Field("max_agents", "Maximum agents", type="number", default=DEFAULT_MAX_AGENTS,
              help="Agents beyond this are not synced (the sync is marked partial)."),
        Field("sca_pass_score", "SCA pass score (%)", type="number", default=DEFAULT_SCA_PASS,
              help="A host passes its CIS benchmark check at or above this SCA score."),
    ),
    evidence_keys=(
        EvidenceKey("wazuh.agent_inventory", "Wazuh agent inventory",
                    "Every agent with its OS, version, status, node and groups.",
                    suggested_control_codes=("LM 1.a", "NI 5.a"), freshness_days=30),
        EvidenceKey("wazuh.agent_coverage", "Wazuh agent coverage",
                    "How many agents are reporting, and which are disconnected or never "
                    "connected.", suggested_control_codes=("LM 1.a", "LM 3.a"),
                    freshness_days=30),
        EvidenceKey("wazuh.alert_summary", "Wazuh alert summary",
                    "Alerts by severity over the last 24 hours and 7 days, and the busiest "
                    "agents.", suggested_control_codes=("LM 3.a", "LM 4.a"), freshness_days=30),
        EvidenceKey("wazuh.fim_summary", "Wazuh file-integrity monitoring",
                    "Monitored files per agent and file-integrity alerts.",
                    suggested_control_codes=("LM 3.a", "LM 4.a"), freshness_days=30),
        EvidenceKey("wazuh.auth_summary", "Wazuh authentication events",
                    "Failed and successful authentication alerts.",
                    suggested_control_codes=("LM 3.a", "LM 4.a"), freshness_days=30),
        EvidenceKey("wazuh.malware_summary", "Wazuh malware and rootcheck",
                    "Rootcheck, anti-malware and VirusTotal alerts.",
                    suggested_control_codes=("LM 3.a", "NI 3.a"), freshness_days=30),
        EvidenceKey("wazuh.ids_summary", "Wazuh IDS (Suricata) alerts",
                    "Network intrusion-detection alerts forwarded to Wazuh.",
                    suggested_control_codes=("NI 3.a", "NI 5.a"), freshness_days=30),
        EvidenceKey("wazuh.sca_summary", "Wazuh SCA (CIS benchmark) scores",
                    "Security configuration assessment score for every agent and policy.",
                    suggested_control_codes=("NI 5.a", "LM 1.a"), freshness_days=30),
    ),
    object_types=("wazuh.agent", "wazuh.sca_policy", "wazuh.alert_summary"),
    emits_hosts=True,
    min_interval_minutes=60,
    default_interval_minutes=1440,
    setup_steps=(
        "Base URL is the Wazuh manager API, e.g. https://wazuh.example.com:55000.",
        "On the manager, create a read-only API user (Server management → Security) with "
        "agents:read, sca:read and syscheck:read.",
        "On the indexer, create a user whose role can read the wazuh-alerts-* indices "
        "(the built-in readall role is enough).",
        "Both endpoints use the TLS options below. Wazuh installs its own CA: paste root-ca.pem "
        "as the custom CA rather than turning verification off.",
        "AuditRail needs network access to port 55000 on the manager and 9200 on the indexer.",
    ),
    docs_path="api/integrations/connectors/wazuh.md",
)


def _secondary_http(ctx: SyncContext, url: str) -> IntegrationHttp:
    """A client for a second endpoint of the same connection, with the same TLS options and
    SSRF guard as `ctx.http`. Tests inject their transport through the engine."""
    from api.integrations import engine as sync_engine
    cfg = ctx.config
    return IntegrationHttp(url, mode=ctx.connector.get("mode") or "EXTERNAL",
                           verify_tls=cfg.get("verify_tls", True) is not False,
                           ca_pem=cfg.get("ca_pem"), transport=sync_engine.TRANSPORT,
                           sleep=getattr(ctx.http, "_sleep", time.sleep))


def _iso(value) -> str | None:
    if not value or not isinstance(value, str) or value.startswith("9999"):
        return None
    try:
        d = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ips(value) -> list[str]:
    out = []
    for v in value if isinstance(value, list) else [value]:
        try:
            out.append(str(ipaddress.ip_address(str(v).strip())))
        except ValueError:
            continue
    return out


def _int(value, default: int) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return n if n > 0 else default


def _pattern(ctx: SyncContext) -> str:
    return str(ctx.config.get("alert_index_pattern") or DEFAULT_PATTERN).strip()


class _Manager:
    """The manager API with its short-lived JWT."""

    def __init__(self, ctx: SyncContext):
        self.ctx, self.http = ctx, ctx.http
        self._at: float | None = None
        self.logins = 0

    def login(self) -> None:
        user = (self.ctx.credentials.get("manager_username") or "").strip()
        pw = self.ctx.credentials.get("manager_password") or ""
        if not user or not pw:
            raise ConnectorError("CONFIG", "the manager API username and password are required")
        self.http.headers.pop("Authorization", None)
        resp = self.http.request("POST", AUTH_PATH, auth=(user, pw), ok=(401, 403))
        if resp.status_code in (401, 403):
            raise ConnectorError("AUTH", "the Wazuh manager rejected the API username or password",
                                 http_status=resp.status_code, endpoint=AUTH_PATH)
        body = parse_json(resp)
        token = ((body or {}).get("data") or {}).get("token") if isinstance(body, dict) else None
        if not token:
            raise ConnectorError("AUTH", "the Wazuh manager did not issue an API token",
                                 endpoint=AUTH_PATH)
        self.http.headers["Authorization"] = f"Bearer {token}"
        self._at = CLOCK()
        self.logins += 1

    def get(self, path: str, params: dict | None = None) -> dict:
        if self._at is None or CLOCK() - self._at > TOKEN_REFRESH_SECONDS:
            self.login()
        resp = self.http.request("GET", path, params=params, ok=(401,))
        if resp.status_code == 401:            # expired or revoked: one fresh token, one retry
            self.login()
            resp = self.http.request("GET", path, params=params, ok=(401,))
            if resp.status_code == 401:
                raise ConnectorError("AUTH", "the Wazuh manager keeps rejecting a fresh token",
                                     http_status=401, endpoint=urlsplit(self.http.url(path)).path)
        body = parse_json(resp)
        if not isinstance(body, dict):
            raise ConnectorError("PARSE", f"unexpected response from {path}", endpoint=path)
        return body.get("data") or {}

    def items(self, path: str, params: dict | None = None, *, limit: int | None = None) -> tuple[list, int]:
        """Offset-paged `affected_items`; returns (items, total the manager reported)."""
        out: list = []
        offset, total = 0, None
        while True:
            want = PAGE if limit is None else min(PAGE, limit - len(out))
            if want <= 0:
                break
            data = self.get(path, {**(params or {}), "offset": offset, "limit": want})
            batch = data.get("affected_items") or []
            total = data.get("total_affected_items", len(batch)) if total is None else total
            out.extend(b for b in batch if isinstance(b, dict))
            offset += len(batch)
            if not batch or offset >= (total or 0):
                break
        return out, int(total or len(out))


class _Indexer:
    def __init__(self, ctx: SyncContext):
        url = str(ctx.config.get("indexer_url") or "").strip()
        if not url:
            raise ConnectorError("CONFIG", "the indexer URL is required")
        self.http = _secondary_http(ctx, url)
        self.auth = ((ctx.credentials.get("indexer_username") or "").strip(),
                     ctx.credentials.get("indexer_password") or "")
        self.pattern = _pattern(ctx)

    def close(self) -> None:
        self.http.close()

    def search(self, body: dict) -> dict:
        path = f"/{quote(self.pattern, safe='*,-_.')}/_search"
        resp = self.http.request("POST", path, json=body, auth=self.auth, ok=(401, 403, 404))
        if resp.status_code in (401, 403):
            raise ConnectorError("AUTH", "the Wazuh indexer rejected the username or password, "
                                         f"or it cannot read {self.pattern}",
                                 http_status=resp.status_code, endpoint="/{pattern}/_search")
        if resp.status_code == 404:
            raise ConnectorError("CONFIG", f"no index matches {self.pattern} on the indexer",
                                 http_status=404, endpoint="/{pattern}/_search")
        data = parse_json(resp)
        if not isinstance(data, dict):
            raise ConnectorError("PARSE", "unexpected response from the indexer",
                                 endpoint="/{pattern}/_search")
        return data


def alert_query(since: str) -> dict:
    by_agent = {"terms": {"field": "agent.name", "size": 5}}
    by_rule = {"terms": {"field": "rule.description", "size": 5}}
    ranges = []
    for key, lo, hi in LEVEL_BANDS:
        r: dict = {"key": key}
        if lo is not None:
            r["from"] = lo
        if hi is not None:
            r["to"] = hi
        ranges.append(r)
    return {
        "size": 0, "track_total_hits": True,
        "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": since}}}]}},
        "aggs": {
            "severity": {"range": {"field": "rule.level", "keyed": True, "ranges": ranges}},
            "categories": {"filters": {"filters": {
                name: {"terms": {"rule.groups": list(groups)}}
                for name, groups in CATEGORIES.items()}},
                "aggs": {"top_agents": by_agent, "top_rules": by_rule}},
            "top_agents": {"terms": {"field": "agent.name", "size": 10}},
        },
    }


def _total(data: dict) -> int:
    total = (data.get("hits") or {}).get("total")
    if isinstance(total, dict):
        return int(total.get("value") or 0)
    return int(total or 0)


def _buckets(agg) -> dict[str, dict]:
    raw = (agg or {}).get("buckets")
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, list):
        return {str(b.get("key")): b for b in raw if isinstance(b, dict)}
    return {}


def _top(agg) -> list[dict]:
    rows = [{"name": str(k), "count": int(b.get("doc_count") or 0)}
            for k, b in _buckets(agg).items()]
    return sorted(rows, key=lambda r: (-r["count"], r["name"]))


def summarise_alerts(data: dict) -> dict:
    aggs = data.get("aggregations") or {}
    sev = _buckets(aggs.get("severity"))
    cats = _buckets(aggs.get("categories"))
    return {
        "total": _total(data),
        "by_severity": {k: int((sev.get(k) or {}).get("doc_count") or 0)
                        for k, _lo, _hi in LEVEL_BANDS},
        "categories": {name: {"count": int((cats.get(name) or {}).get("doc_count") or 0),
                              "top_agents": _top((cats.get(name) or {}).get("top_agents")),
                              "top_rules": _top((cats.get(name) or {}).get("top_rules"))}
                       for name in CATEGORIES},
        "top_agents": _top(aggs.get("top_agents")),
    }


class Connector(BaseConnector):
    def validate(self, *, config: dict, credentials: dict, creating: bool) -> list[str]:
        errs = []
        url = str(config.get("indexer_url") or "").strip()
        if url:
            try:
                check_target(url, mode="EXTERNAL")
            except ConnectorError as e:
                errs.append(f"Indexer URL: {e.message}")
        pattern = str(config.get("alert_index_pattern") or DEFAULT_PATTERN)
        if any(c in pattern for c in "/ ?#\\"):
            errs.append("the alert index pattern may not contain /, spaces, ? or #")
        for name in ("max_agents", "sca_pass_score"):
            v = config.get(name)
            if v not in (None, "") and (not isinstance(v, int) or v <= 0):
                errs.append(f"{name.replace('_', ' ')} must be a positive number")
        if isinstance(config.get("sca_pass_score"), int) and config["sca_pass_score"] > 100:
            errs.append("the SCA pass score is a percentage (1–100)")
        return errs

    # ── test ────────────────────────────────────────────────────────────────────────────

    def test(self, ctx: SyncContext) -> TestResult:
        mgr = _Manager(ctx)
        mgr.login()
        info = mgr.get("/")
        status = _status_counts(mgr.get("/agents/summary/status"))
        idx = _Indexer(ctx)
        try:
            data = idx.search({"size": 0, "track_total_hits": True,
                               "query": {"range": {"timestamp": {"gte": "now-24h"}}}})
        finally:
            idx.close()
        version = info.get("api_version") or "unknown"
        return TestResult(True, f"Connected to Wazuh {version}: {status['active']} of "
                                f"{status['total']} agents active; the indexer holds "
                                f"{_total(data)} alerts from the last 24 hours",
                          {"manager_version": version, "agents_total": status["total"],
                           "agents_active": status["active"], "indexer_pattern": idx.pattern,
                           "alerts_24h": _total(data)})

    # ── sync ────────────────────────────────────────────────────────────────────────────

    def sync(self, ctx: SyncContext) -> None:
        # A forbidden indexer target is a configuration fault, not a transient outage: fail
        # before collecting anything rather than finish PARTIAL.
        check_target(str(ctx.config.get("indexer_url") or ""),
                     mode=ctx.connector.get("mode") or "EXTERNAL")
        mgr = _Manager(ctx)
        mgr.login()
        max_agents = _int(ctx.config.get("max_agents"), DEFAULT_MAX_AGENTS)
        pass_score = _int(ctx.config.get("sca_pass_score"), DEFAULT_SCA_PASS)
        agents, total = mgr.items("/agents", {"select": _AGENT_FIELDS, "sort": "+id"},
                                  limit=max_agents)
        status = _status_counts(mgr.get("/agents/summary/status"))
        if total > len(agents):
            ctx.error("CONFIG", f"the manager reports {total} agents; only the first "
                                f"{len(agents)} were synced — raise Maximum agents")

        inventory, sca_rows, fim_rows, per_agent_errors = [], [], [], 0
        for a in sorted(agents, key=lambda x: str(x.get("id"))):
            aid = str(a.get("id") or "").strip()
            if not aid:
                continue
            os_ = a.get("os") or {}
            groups = sorted(str(g) for g in (a.get("group") or []) if g)
            entry = {"id": aid, "name": a.get("name"), "ip": a.get("ip"),
                     "os_name": os_.get("name"), "os_version": os_.get("version"),
                     "platform": os_.get("platform"), "version": a.get("version"),
                     "status": a.get("status"), "node": a.get("node_name"), "groups": groups}
            ctx.upsert_host(aid, hostname=a.get("name"), ip_addresses=_ips(a.get("ip")),
                            host_kind="SERVER", os_name=os_.get("name"),
                            os_version=os_.get("version"), platform=os_.get("platform"),
                            agent_name="wazuh-agent", agent_version=a.get("version"),
                            status=_STATUS.get(str(a.get("status")), "NEVER_SEEN"),
                            last_seen_at=_iso(a.get("lastKeepAlive")))

            policies: list[dict] = []
            fim: dict = {"monitored_files": None, "latest_change": None}
            if a.get("status") != "never_connected":
                try:
                    policies = self._sca(mgr, ctx, aid, pass_score)
                except ConnectorError as e:
                    if e.kind == "AUTH":
                        raise
                    per_agent_errors += 1
                try:
                    fim = self._fim(mgr, ctx, aid)
                except ConnectorError as e:
                    if e.kind == "AUTH":
                        raise
                    per_agent_errors += 1
            for p in policies:
                sca_rows.append({"agent_id": aid, "agent": a.get("name"), **p})
            fim_rows.append({"agent_id": aid, "agent": a.get("name"), **fim})
            entry["sca_score"] = _avg([p["score"] for p in policies])
            entry["fim_monitored_files"] = fim["monitored_files"]
            inventory.append(entry)
            ctx.emit_object("wazuh.agent", aid, entry, display_name=a.get("name") or aid)
        if per_agent_errors:
            ctx.error("HTTP", f"SCA or FIM data could not be read for {per_agent_errors} "
                              "agent request(s); those agents show no score",
                      endpoint="/sca/{agent_id} · /syscheck/{agent_id}")

        not_reporting = [{"id": a["id"], "name": a["name"], "status": a["status"]}
                         for a in inventory if a["status"] != "active"]
        coverage_pct = round(100.0 * status["active"] / status["total"], 1) if status["total"] else 0.0
        versions: dict[str, int] = {}
        for a in inventory:
            versions[str(a["version"] or "unknown")] = versions.get(str(a["version"] or "unknown"), 0) + 1

        ctx.emit_evidence("wazuh.agent_inventory", {"count": len(inventory), "agents": inventory},
                          summary={"count": len(inventory), "active": status["active"]},
                          source_ref="/agents")
        ctx.emit_evidence("wazuh.agent_coverage", {
            "total": status["total"], "active": status["active"],
            "disconnected": status["disconnected"], "never_connected": status["never_connected"],
            "pending": status["pending"], "coverage_pct": coverage_pct,
            "not_reporting": not_reporting, "agent_versions": dict(sorted(versions.items())),
        }, summary={"total": status["total"], "active": status["active"],
                    "disconnected": status["disconnected"],
                    "never_connected": status["never_connected"], "coverage_pct": coverage_pct},
            source_ref="/agents/summary/status")

        sca_scores = [r["score"] for r in sca_rows if r["score"] is not None]
        sca_summary = {
            "policies": len(sca_rows), "agents_assessed": len({r["agent_id"] for r in sca_rows}),
            "average_score": _avg(sca_scores), "pass_score": pass_score,
            "passing": sum(1 for s in sca_scores if s >= pass_score),
            "failing": sum(1 for s in sca_scores if s < pass_score),
        }
        sca_rows.sort(key=lambda r: (r["agent_id"], r["policy_id"]))
        ctx.emit_evidence("wazuh.sca_summary", {**sca_summary, "results": sca_rows},
                          summary=sca_summary, source_ref="/sca/{agent_id}")

        # Alerts. An unreachable indexer leaves the manager data standing (PARTIAL), and
        # leaves the previous alert evidence untouched rather than overwriting it with zeros.
        windows: dict[str, dict] | None = None
        try:
            idx = _Indexer(ctx)
            try:
                windows = {label: summarise_alerts(idx.search(alert_query(since)))
                           for label, since in WINDOWS}
            finally:
                idx.close()
        except ConnectorError as e:
            ctx.error(e.kind, f"indexer: {e.message}", http_status=e.http_status,
                      endpoint=e.endpoint)

        fim_monitored = [r for r in fim_rows if r["monitored_files"]]
        fim_base = {"agents_with_fim": len(fim_monitored), "agents": len(fim_rows),
                    "monitored_files": sum(r["monitored_files"] or 0 for r in fim_rows)}
        if windows is None:
            ctx.emit_evidence("wazuh.fim_summary", {**fim_base, "alerts": None,
                                                    "per_agent": fim_rows},
                              summary={**fim_base, "alerts_24h": None, "alerts_7d": None},
                              source_ref="/syscheck/{agent_id}")
            return
        pattern = _pattern(ctx)
        ref = f"{pattern}/_search"
        alert_summary = {label: {"total": w["total"], "by_severity": w["by_severity"],
                                 "top_agents": w["top_agents"]} for label, w in windows.items()}
        ctx.emit_evidence("wazuh.alert_summary", {"index_pattern": pattern, **alert_summary},
                          summary=alert_summary, source_ref=ref)

        def cat(name: str) -> dict:
            return {label: w["categories"][name] for label, w in windows.items()}

        ctx.emit_evidence("wazuh.fim_summary", {**fim_base, "alerts": cat("fim"),
                                                "per_agent": fim_rows},
                          summary={**fim_base, **_counts(cat("fim"))},
                          source_ref="/syscheck/{agent_id}")
        auth = {"failed": cat("auth_failed"), "success": cat("auth_success")}
        ctx.emit_evidence("wazuh.auth_summary", auth, summary={
            "failed_24h": auth["failed"]["24h"]["count"], "failed_7d": auth["failed"]["7d"]["count"],
            "success_24h": auth["success"]["24h"]["count"],
            "success_7d": auth["success"]["7d"]["count"]}, source_ref=ref)
        ctx.emit_evidence("wazuh.malware_summary", cat("malware"),
                          summary=_counts(cat("malware")), source_ref=ref)
        ctx.emit_evidence("wazuh.ids_summary", cat("ids"), summary=_counts(cat("ids")),
                          source_ref=ref)

        ctx.emit_object("wazuh.alert_summary", "alerts", alert_summary, display_name="All alerts")
        for name, label in (("fim", "File integrity"), ("auth_failed", "Authentication failures"),
                            ("auth_success", "Authentication successes"),
                            ("malware", "Malware / rootcheck"), ("ids", "IDS / Suricata")):
            ctx.emit_object("wazuh.alert_summary", name, cat(name), display_name=label)

    # ── per agent ───────────────────────────────────────────────────────────────────────

    def _sca(self, mgr: _Manager, ctx: SyncContext, aid: str, pass_score: int) -> list[dict]:
        items, _ = mgr.items(f"/sca/{quote(aid)}")
        out = []
        for p in items:
            pid = str(p.get("policy_id") or "").strip()
            if not pid:
                continue
            score = p.get("score")
            score = int(score) if isinstance(score, (int, float)) else None
            row = {"policy_id": pid, "policy": p.get("name"), "score": score,
                   "pass": int(p.get("pass") or 0), "fail": int(p.get("fail") or 0),
                   "invalid": int(p.get("invalid") or 0),
                   "total_checks": int(p.get("total_checks") or 0)}
            out.append(row)
            result = "UNKNOWN" if score is None else ("PASS" if score >= pass_score else "FAIL")
            ctx.record_check(aid, f"wazuh.sca.{pid}", f"CIS benchmark: {p.get('name') or pid}",
                             result, category="CIS",
                             detail={**row, "pass_score": pass_score,
                                     "end_scan": _iso(p.get("end_scan"))})
            ctx.emit_object("wazuh.sca_policy", f"{aid}:{pid}", {"agent_id": aid, **row},
                            display_name=f"{p.get('name') or pid} · {aid}")
        return sorted(out, key=lambda r: r["policy_id"])

    def _fim(self, mgr: _Manager, ctx: SyncContext, aid: str) -> dict:
        data = mgr.get(f"/syscheck/{quote(aid)}", {"limit": 1, "sort": "-date",
                                                   "select": "file,date"})
        items = data.get("affected_items") or []
        monitored = int(data.get("total_affected_items") or len(items))
        latest = _iso(items[0].get("date")) if items and isinstance(items[0], dict) else None
        ctx.record_check(aid, "wazuh.fim", "File-integrity monitoring active",
                         "PASS" if monitored else "FAIL", category="FIM",
                         detail={"monitored_files": monitored, "latest_change": latest})
        return {"monitored_files": monitored, "latest_change": latest}


def _status_counts(data: dict) -> dict:
    """`/agents/summary/status` nests the counts under `connection` from 4.4 on."""
    src = data.get("connection") if isinstance(data.get("connection"), dict) else data
    out = {k: int(src.get(k) or 0) for k in ("active", "disconnected", "never_connected",
                                               "pending")}
    out["total"] = int(src.get("total") or sum(out.values()))
    return out


def _avg(values) -> float | None:
    vals = [v for v in values if v is not None]
    return round(sum(vals) / len(vals), 1) if vals else None


def _counts(by_window: dict) -> dict:
    return {f"alerts_{label}": (w or {}).get("count", 0) for label, w in by_window.items()}
