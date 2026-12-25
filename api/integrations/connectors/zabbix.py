"""Zabbix connector (#70). Setup for admins: zabbix.md next to this file.

JSON-RPC at `…/api_jsonrpc.php` with an API token. The API changed shape between the LTS
releases this supports (6.0 and later), so `apiinfo.version` is asked first, unauthenticated
(Zabbix refuses it with credentials), and decides:

| Zabbix   | token goes in                        | host groups parameter / key   |
|----------|--------------------------------------|-------------------------------|
| 6.0–6.2  | the request body's `auth` field      | `selectGroups` → `groups`     |
| 6.4      | `Authorization: Bearer` header       | `selectGroups` → `groups`     |
| 7.0+     | `Authorization: Bearer` header       | `selectHostGroups` → `hostgroups` |

Classification: a host whose every interface is SNMP (`type` 2) is a network device; so is a
host in a group whose name contains one of the configured keywords. Router / firewall / switch
comes from the inventory `type` fields, else from the group names.

Read-only (`*.get` and `apiinfo.version` only).
"""

from __future__ import annotations

import json
import re

from api.integrations.base import BaseConnector, ConnectorError, SyncContext, TestResult
from api.integrations.http import parse_json
from api.integrations.registry import ConnectorType, EvidenceKey, Field

ENDPOINT = "api_jsonrpc.php"
MIN_VERSION = (6, 0)
BEARER_FROM = (6, 4)
HOSTGROUPS_FROM = (7, 0)
DEFAULT_GROUP_KEYWORDS = "router,firewall,switch,network"
SUBTYPES = ("firewall", "router", "switch")
SEVERITIES = ("not_classified", "information", "warning", "average", "high", "disaster")
_IFACE_TYPES = {"1": "agent", "2": "snmp", "3": "ipmi", "4": "jmx"}
_AVAILABLE = {"1": "ONLINE", "2": "OFFLINE"}
_AUTH_HINTS = ("not authori", "session terminated", "api token", "re-login", "permission",
               "no permissions", "not authorised")

TYPE = ConnectorType(
    key="zabbix",
    display_name="Zabbix",
    category="BYO_TOOL",
    description="Server and network-device inventory, monitoring coverage and availability, "
                "and active problems by severity from your own Zabbix (6.0 LTS or later).",
    modes=("EXTERNAL",),
    base_url_required=True,
    credential_fields=(
        Field("api_token", "API token", type="password", required=True, secret=True,
              help="Users → API tokens. The token's user needs read access to the host "
                   "groups you want collected."),
    ),
    config_fields=(
        Field("network_device_groups", "Network-device group keywords",
              default=DEFAULT_GROUP_KEYWORDS, placeholder=DEFAULT_GROUP_KEYWORDS,
              help="Comma-separated. A host in a group whose name contains one of these is "
                   "counted as a network device (router, firewall, switch)."),
    ),
    evidence_keys=(
        EvidenceKey("zabbix.host_inventory", "Zabbix host and network-device inventory",
                    "Every monitored host with its kind, interfaces, groups and OS.",
                    suggested_control_codes=("NI 1.a",), freshness_days=30),
        EvidenceKey("zabbix.monitoring_coverage", "Zabbix monitoring coverage",
                    "How many servers and network devices are monitored and available.",
                    suggested_control_codes=("NI 5.a", "LM 3.a"), freshness_days=30),
        EvidenceKey("zabbix.active_problems_summary", "Zabbix active problems",
                    "Unresolved, unsuppressed problems by severity and host.",
                    suggested_control_codes=("NI 5.a", "LM 3.a"), freshness_days=30),
    ),
    object_types=("zabbix.host", "zabbix.network_device", "zabbix.problems_summary"),
    emits_hosts=True,
    min_interval_minutes=60,
    default_interval_minutes=1440,
    setup_steps=(
        "Base URL is your Zabbix frontend, e.g. https://zabbix.example.com/zabbix (or the "
        "full …/api_jsonrpc.php address). Zabbix 6.0 LTS or later is required.",
        "Create a dedicated user in a group with read-only permission on the host groups to "
        "collect, then create an API token for it (Users → API tokens).",
        "Optional: adjust the network-device keywords to match how your host groups are named.",
        "AuditRail needs network access to the Zabbix frontend over HTTPS.",
    ),
    docs_path="api/integrations/connectors/zabbix.md",
)


def api_url(base_url: str) -> str:
    base = (base_url or "").rstrip("/")
    return base if base.endswith(ENDPOINT) else f"{base}/{ENDPOINT}"


def parse_version(text: str) -> tuple[int, int]:
    m = re.match(r"\s*(\d+)\.(\d+)", str(text or ""))
    if not m:
        raise ConnectorError("PARSE", f"Zabbix reported an unreadable version {text!r}",
                             endpoint="apiinfo.version")
    return int(m.group(1)), int(m.group(2))


def keywords(config: dict) -> list[str]:
    raw = config.get("network_device_groups")
    raw = DEFAULT_GROUP_KEYWORDS if raw is None else str(raw)
    return [k.strip().lower() for k in raw.split(",") if k.strip()]


class _Rpc:
    def __init__(self, ctx: SyncContext):
        self.ctx = ctx
        self.url = api_url(ctx.http.base_url)
        self.version: tuple[int, int] | None = None
        self.version_text: str | None = None
        self._id = 0

    def call(self, method: str, params, *, auth: bool = True):
        self._id += 1
        body: dict = {"jsonrpc": "2.0", "method": method, "params": params, "id": self._id}
        headers = {"Content-Type": "application/json-rpc"}
        token = (self.ctx.credentials.get("api_token") or "").strip()
        if auth:
            if not token:
                raise ConnectorError("CONFIG", "no Zabbix API token is stored")
            if self.version is None:
                self.detect()
            if self.version >= BEARER_FROM:
                headers["Authorization"] = f"Bearer {token}"
            else:
                body["auth"] = token
        resp = self.ctx.http.request("POST", self.url, content=json.dumps(body),
                                     headers=headers, ok=(401, 403, 412))
        if resp.status_code in (401, 403, 412):
            raise ConnectorError("AUTH", f"Zabbix refused {method} ({resp.status_code}) — check "
                                         "the API token", http_status=resp.status_code,
                                 endpoint=method)
        data = parse_json(resp)
        if not isinstance(data, dict):
            raise ConnectorError("PARSE", f"unexpected response to {method}", endpoint=method)
        err = data.get("error")
        if err:
            text = f"{err.get('message') or ''} {err.get('data') or ''}".strip()[:300]
            if any(h in text.lower() for h in _AUTH_HINTS):
                raise ConnectorError("AUTH", f"Zabbix rejected the API token for {method}: {text}",
                                     endpoint=method)
            raise ConnectorError("HTTP", f"Zabbix answered {method} with an error: {text}",
                                 endpoint=method)
        if "result" not in data:
            raise ConnectorError("PARSE", f"no result in the response to {method}", endpoint=method)
        return data["result"]

    def detect(self) -> tuple[int, int]:
        text = str(self.call("apiinfo.version", [], auth=False))
        version = parse_version(text)
        if version < MIN_VERSION:
            raise ConnectorError("CONFIG", f"Zabbix {text} is not supported — AuditRail needs "
                                           "Zabbix 6.0 LTS or later", endpoint="apiinfo.version")
        self.version, self.version_text = version, text
        return version

    @property
    def groups_param(self) -> tuple[str, str]:
        if self.version is not None and self.version >= HOSTGROUPS_FROM:
            return "selectHostGroups", "hostgroups"
        return "selectGroups", "groups"


def classify(host: dict, group_names: list[str], kw: list[str]) -> tuple[str, str | None]:
    """→ (host_kind, network subtype or None)."""
    types = {str(i.get("type")) for i in host.get("interfaces") or [] if isinstance(i, dict)}
    snmp_only = bool(types) and types == {"2"}
    lowered = [g.lower() for g in group_names]
    in_network_group = any(k in g for g in lowered for k in kw)
    if not (snmp_only or in_network_group):
        return "SERVER", None
    inv = host.get("inventory") if isinstance(host.get("inventory"), dict) else {}
    for text in (inv.get("type"), inv.get("type_full"), *lowered):
        low = str(text or "").lower()
        for sub in SUBTYPES:
            if sub in low:
                return "NETWORK_DEVICE", sub
    return "NETWORK_DEVICE", "network_device"


def availability(host: dict) -> str:
    ifaces = [i for i in host.get("interfaces") or [] if isinstance(i, dict)]
    states = [str(i.get("available")) for i in ifaces if str(i.get("main", "1")) == "1"] \
        or [str(i.get("available")) for i in ifaces]
    if not states and host.get("active_available") is not None:      # 7.0 active-agent hosts
        states = [str(host["active_available"])]
    if "1" in states:
        return "ONLINE"
    if "2" in states:
        return "OFFLINE"
    return "NEVER_SEEN"


def _severity_counts(problems: list[dict]) -> dict[str, int]:
    out = {s: 0 for s in SEVERITIES}
    for p in problems:
        try:
            out[SEVERITIES[int(p.get("severity") or 0)]] += 1
        except (ValueError, IndexError):
            out["not_classified"] += 1
    return out


class Connector(BaseConnector):
    def validate(self, *, config: dict, credentials: dict, creating: bool) -> list[str]:
        if config.get("network_device_groups") and len(str(config["network_device_groups"])) > 500:
            return ["the network-device keywords are too long"]
        return []

    def test(self, ctx: SyncContext) -> TestResult:
        rpc = _Rpc(ctx)
        rpc.detect()
        count = rpc.call("host.get", {"countOutput": True})
        mode = "Bearer header" if rpc.version >= BEARER_FROM else "auth field"
        return TestResult(True, f"Connected to Zabbix {rpc.version_text}; {count} hosts visible "
                                "to this token",
                          {"version": rpc.version_text, "hosts": int(count or 0), "auth": mode})

    def sync(self, ctx: SyncContext) -> None:
        rpc = _Rpc(ctx)
        rpc.detect()
        gparam, gkey = rpc.groups_param
        kw = keywords(ctx.config)
        hosts = rpc.call("host.get", {
            "output": ["hostid", "host", "name", "status", "maintenance_status"]
                      + (["active_available"] if rpc.version >= HOSTGROUPS_FROM else []),
            "selectInterfaces": ["interfaceid", "ip", "dns", "type", "main", "available", "useip"],
            "selectInventory": ["type", "type_full", "os", "os_short", "vendor", "model",
                                "hardware"],
            gparam: ["groupid", "name"],
            "sortfield": "name",
        }) or []
        problems = rpc.call("problem.get", {
            "output": ["eventid", "objectid", "name", "severity", "acknowledged"],
            "source": 0, "object": 0, "recent": False, "suppressed": False,
            "sortfield": ["eventid"], "sortorder": "DESC",
        }) or []
        trigger_ids = sorted({str(p.get("objectid")) for p in problems if p.get("objectid")})
        trigger_hosts: dict[str, list[str]] = {}
        if trigger_ids:
            for trig in rpc.call("trigger.get", {"triggerids": trigger_ids,
                                                 "output": ["triggerid"],
                                                 "selectHosts": ["hostid"]}) or []:
                trigger_hosts[str(trig.get("triggerid"))] = sorted(
                    str(h.get("hostid")) for h in trig.get("hosts") or [] if h.get("hostid"))
        triggers_total = int(rpc.call("trigger.get", {"countOutput": True, "monitored": True}) or 0)
        triggers_problem = int(rpc.call("trigger.get", {"countOutput": True, "monitored": True,
                                                        "filter": {"value": 1}}) or 0)

        per_host: dict[str, list[dict]] = {}
        for p in problems:
            for hid in trigger_hosts.get(str(p.get("objectid")), []):
                per_host.setdefault(hid, []).append(p)

        inventory: list[dict] = []
        for h in sorted((x for x in hosts if isinstance(x, dict) and x.get("hostid")),
                        key=lambda x: (str(x.get("name") or x.get("host")).lower(), str(x["hostid"]))):
            hid = str(h["hostid"])
            groups = sorted(str(g.get("name")) for g in h.get(gkey) or h.get("groups") or []
                            if isinstance(g, dict) and g.get("name"))
            kind, subtype = classify(h, groups, kw)
            avail = availability(h)
            inv = h.get("inventory") if isinstance(h.get("inventory"), dict) else {}
            ifaces = [i for i in h.get("interfaces") or [] if isinstance(i, dict)]
            ips = sorted({str(i.get("ip")) for i in ifaces if i.get("ip") and str(i.get("ip")) != "0.0.0.0"})
            hp = per_host.get(hid, [])
            counts = _severity_counts(hp)
            entry = {
                "hostid": hid, "host": h.get("host"), "name": h.get("name") or h.get("host"),
                "kind": kind, "subtype": subtype, "monitored": str(h.get("status")) == "0",
                "maintenance": str(h.get("maintenance_status")) == "1", "availability": avail,
                "groups": groups, "ips": ips,
                "interfaces": sorted(_IFACE_TYPES.get(str(i.get("type")), "other") for i in ifaces),
                "os": inv.get("os_short") or inv.get("os") or None,
                "vendor": inv.get("vendor") or None, "model": inv.get("model") or None,
                "active_problems": len(hp),
                "problems_by_severity": {k: v for k, v in counts.items() if v},
            }
            inventory.append(entry)
            ctx.upsert_host(hid, hostname=entry["name"], ip_addresses=ips, host_kind=kind,
                            os_name=entry["os"], platform=subtype or (inv.get("os_short") or None),
                            agent_name="zabbix", status=avail)
            ctx.record_check(hid, "zabbix.availability", "Monitored and available in Zabbix",
                             {"ONLINE": "PASS", "OFFLINE": "FAIL"}.get(avail, "UNKNOWN")
                             if entry["monitored"] else "NOT_APPLICABLE",
                             category="MONITORING",
                             detail={"availability": avail, "monitored": entry["monitored"],
                                     "interfaces": entry["interfaces"]})
            severe = counts["high"] + counts["disaster"]
            ctx.record_check(hid, "zabbix.problems", "No high or disaster problems open",
                             "FAIL" if severe else "PASS", category="MONITORING",
                             detail={"active_problems": len(hp), **entry["problems_by_severity"]})
            ctx.emit_object("zabbix.network_device" if kind == "NETWORK_DEVICE" else "zabbix.host",
                            hid, entry, display_name=entry["name"])

        def _kind_counts(rows):
            return {"total": len(rows), "monitored": sum(1 for r in rows if r["monitored"]),
                    "online": sum(1 for r in rows if r["availability"] == "ONLINE"),
                    "offline": sum(1 for r in rows if r["availability"] == "OFFLINE"),
                    "unknown": sum(1 for r in rows if r["availability"] == "NEVER_SEEN")}

        servers = [r for r in inventory if r["kind"] == "SERVER"]
        devices = [r for r in inventory if r["kind"] == "NETWORK_DEVICE"]
        subtypes: dict[str, int] = {}
        for d in devices:
            subtypes[d["subtype"]] = subtypes.get(d["subtype"], 0) + 1
        monitored = [r for r in inventory if r["monitored"]]
        online = sum(1 for r in monitored if r["availability"] == "ONLINE")
        avail_pct = round(100.0 * online / len(monitored), 1) if monitored else 0.0
        all_counts = _severity_counts(problems)

        ctx.emit_evidence("zabbix.host_inventory", {
            "version": rpc.version_text, "count": len(inventory), "hosts": inventory,
        }, summary={"hosts": len(inventory), "servers": len(servers),
                    "network_devices": len(devices)}, source_ref="host.get")
        coverage = {"servers": _kind_counts(servers), "network_devices": _kind_counts(devices),
                    "network_device_types": dict(sorted(subtypes.items())),
                    "availability_pct": avail_pct}
        ctx.emit_evidence("zabbix.monitoring_coverage", {
            **coverage,
            "unavailable": [{"hostid": r["hostid"], "name": r["name"], "kind": r["kind"],
                             "availability": r["availability"]}
                            for r in monitored if r["availability"] != "ONLINE"],
        }, summary={"servers": len(servers), "network_devices": len(devices),
                    "monitored": len(monitored), "online": online,
                    "availability_pct": avail_pct}, source_ref="host.get")
        names = {r["hostid"]: r["name"] for r in inventory}
        problem_rows = sorted(
            ({"name": p.get("name"), "severity": SEVERITIES[int(p.get("severity") or 0)]
              if str(p.get("severity") or "0").isdigit() and int(p.get("severity") or 0) < 6
              else "not_classified",
              "acknowledged": str(p.get("acknowledged")) == "1",
              "hosts": sorted(names.get(h, h) for h in trigger_hosts.get(str(p.get("objectid")), []))}
             for p in problems),
            key=lambda r: (-SEVERITIES.index(r["severity"]), str(r["name"]), r["hosts"]))
        summary = {"active": len(problems), "by_severity": all_counts,
                   "triggers_monitored": triggers_total, "triggers_in_problem": triggers_problem,
                   "hosts_with_problems": sum(1 for r in inventory if r["active_problems"])}
        ctx.emit_evidence("zabbix.active_problems_summary", {**summary, "problems": problem_rows},
                          summary=summary, source_ref="problem.get")
        ctx.emit_object("zabbix.problems_summary", "active", {**summary, **coverage},
                        display_name="Active problems")
