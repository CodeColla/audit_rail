"""Context-aware severity for the vulnerability register (#95).

A scanner grades a finding on its own: every open port naabu finds is INFO, SSH password login
is INFO, wherever the host sits. AuditRail re-grades each finding in context and keeps both:

  • `vulnerabilities.scanner_severity` is the scanner's grade, never changed by a rule or a person;
  • `vulnerabilities.severity` is the EFFECTIVE grade, which SLA, dashboards, control tests,
    findings and exports already read, so every consumer follows it with no change of its own;
  • `severity_source` (SCANNER | RULE | MANUAL), `severity_rule_id` and `severity_reason` say why.

Context signals: the host's exposure (the matching scan target's `exposure`, else inferred from the
IP), the port, the rule id (Nuclei template id), the Nuclei tags, the linked asset's criticality,
and the other open findings on the same host (correlation).

Rules run in priority order (lowest number first). The first matching SET fixes the base grade
(the scanner's otherwise); every matching RAISE_TO_AT_LEAST / LOWER_TO_AT_MOST then composes on
top, in order. The result is always one of CRITICAL…INFO. A MANUAL grade is never overridden, by
ingest or by a re-grade, until a person resets it.

Grading happens inside `vulnerabilities.ingest()` (not after it), in the same insert/update, plus
a second pass over every host the batch touched, so a correlation rule sees the whole batch. A
rule change regrades nothing by itself: an Admin previews and then runs `regrade()`.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from sqlalchemy import func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from api.core.database import t
from api.core.util import now_iso

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
RANK = {s: i for i, s in enumerate(SEVERITIES)}          # 0 = most severe
ACTIONS = ("SET", "RAISE_TO_AT_LEAST", "LOWER_TO_AT_MOST")
EXPOSURES = ("INTERNET", "DMZ", "INTERNAL")
CRITICALITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SOURCES = ("SCANNER", "RULE", "MANUAL")
OPEN_STATUSES = ("OPEN", "IN_PROGRESS", "FIXED_PENDING_RETEST")
#: Statuses whose findings still exist on the host, so they count for correlation. A risk
#: acceptance does not remove the weakness; a close or a false positive does.
PRESENT_STATUSES = OPEN_STATUSES + ("RISK_ACCEPTED",)
CONDITION_KEYS = ("ports", "template_ids", "tags_any", "exposure_in", "asset_criticality_in",
                  "scanner_severity_in", "with_rule_ids_on_same_host")

#: Exposure inference (PLAN §2.9). Written out rather than `ip.is_private`, which also counts the
#: documentation ranges (192.0.2/24, 198.51.100/24, 203.0.113/24) and others as private.
INTERNAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",       # RFC 1918
    "100.64.0.0/10",                                       # carrier-grade NAT (RFC 6598)
    "127.0.0.0/8", "169.254.0.0/16",                       # loopback, link-local
    "::1/128", "fe80::/10", "fc00::/7"))                   # IPv6 loopback, link-local, ULA

# ── the built-in rule set (Decision 10; values are Sumit's to review) ───────────────────

#: Remote-access, file-sharing, database, cache and broker ports that should not face the internet.
SENSITIVE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 3389: "RDP",
                   5432: "PostgreSQL", 3306: "MySQL / MariaDB", 1433: "Microsoft SQL Server",
                   27017: "MongoDB", 6379: "Redis", 5672: "AMQP (RabbitMQ)",
                   9200: "Elasticsearch", 11211: "Memcached"}
#: The subset that is High on the internet: databases and data stores, RDP, Telnet and SMB.
HIGH_RISK_PORTS = {23: "Telnet", 445: "SMB", 3389: "RDP", 5432: "PostgreSQL",
                   3306: "MySQL / MariaDB", 1433: "Microsoft SQL Server", 27017: "MongoDB",
                   6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached"}
#: naabu and nmap file an open port under this rule id. Port rules match only these findings, so
#: a Nuclei banner check that happens to run on port 22 keeps its own grade.
OPEN_PORT = "open-port"
REACHABLE = ["INTERNET", "DMZ"]

BUILTIN_RULES: list[dict] = [
    {"builtin_key": "sensitive-port-internet", "priority": 10,
     "name": "Sensitive port reachable from the internet",
     "description": "Remote-access, file-sharing, database and broker ports should not face the "
                    "internet (or a DMZ). At least Medium.",
     "conditions": {"template_ids": [OPEN_PORT], "ports": sorted(SENSITIVE_PORTS),
                    "exposure_in": REACHABLE},
     "action": "RAISE_TO_AT_LEAST", "target_severity": "MEDIUM"},
    {"builtin_key": "high-risk-port-internet", "priority": 20,
     "name": "Database, RDP, Telnet or SMB port reachable from the internet",
     "description": "Databases and data stores, RDP, Telnet and SMB facing the internet (or a "
                    "DMZ) are a direct attack path. At least High.",
     "conditions": {"template_ids": [OPEN_PORT], "ports": sorted(HIGH_RISK_PORTS),
                    "exposure_in": REACHABLE},
     "action": "RAISE_TO_AT_LEAST", "target_severity": "HIGH"},
    {"builtin_key": "ssh-password-auth-internet", "priority": 30,
     "name": "SSH password login reachable from the internet",
     "description": "Password authentication on an internet-facing SSH server invites brute "
                    "force. At least High.",
     "conditions": {"template_ids": ["ssh-password-auth"], "exposure_in": REACHABLE},
     "action": "RAISE_TO_AT_LEAST", "target_severity": "HIGH"},
    {"builtin_key": "ssh-weak-config-internal", "priority": 40,
     "name": "Weak SSH configuration on an internal host",
     "description": "Port 22 with password login and SHA-1 HMAC on the same host: together a "
                    "real SSH weakness, even inside the network. At least Medium.",
     "conditions": {"ports": [22], "exposure_in": ["INTERNAL"],
                    "with_rule_ids_on_same_host": ["ssh-password-auth", "ssh-sha1-hmac-algo"]},
     "action": "RAISE_TO_AT_LEAST", "target_severity": "MEDIUM"},
    {"builtin_key": "ssh-weak-config-internet", "priority": 41,
     "name": "Weak SSH configuration reachable from the internet",
     "description": "Port 22 with password login and SHA-1 HMAC on the same internet-facing (or "
                    "DMZ) host. At least High.",
     "conditions": {"ports": [22], "exposure_in": REACHABLE,
                    "with_rule_ids_on_same_host": ["ssh-password-auth", "ssh-sha1-hmac-algo"]},
     "action": "RAISE_TO_AT_LEAST", "target_severity": "HIGH"},
    {"builtin_key": "default-login", "priority": 50,
     "name": "Default login",
     "description": "A default or well-known credential works. At least High, wherever it is.",
     "conditions": {"tags_any": ["default-login"]},
     "action": "RAISE_TO_AT_LEAST", "target_severity": "HIGH"},
    {"builtin_key": "sensitive-port-critical-asset", "priority": 60,
     "name": "Sensitive port on a high-criticality internal asset",
     "description": "A sensitive port open on an internal asset rated High or Critical is worth "
                    "tracking. At least Low.",
     "conditions": {"template_ids": [OPEN_PORT], "ports": sorted(SENSITIVE_PORTS),
                    "exposure_in": ["INTERNAL"], "asset_criticality_in": ["HIGH", "CRITICAL"]},
     "action": "RAISE_TO_AT_LEAST", "target_severity": "LOW"},
]


# ── pure helpers ────────────────────────────────────────────────────────────────────────

def _ip(value: str | None):
    try:
        return ipaddress.ip_address((value or "").strip())
    except ValueError:
        return None


def infer_exposure(ip: str | None) -> str | None:
    """INTERNAL for private, CGNAT, loopback, link-local and ULA addresses; INTERNET for any other
    IP; None when there is no IP literal (a bare host name is never resolved: offline appliance)."""
    addr = _ip(ip)
    if addr is None:
        return None
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    return "INTERNAL" if any(addr in n for n in INTERNAL_NETS) else "INTERNET"


def rule_stem(rule_id: str | None) -> str:
    """A Nuclei rule id is `template-id:matcher-name`; conditions name the template."""
    return (rule_id or "").split(":", 1)[0].strip().lower()


def corr_key(ip: str | None, host: str | None) -> str:
    """Which host a finding is on, for correlation: the IP when known (naabu reports only the IP,
    Nuclei often both), else the host name."""
    return (ip or host or "").strip().lower()


def host_facts(rule_id: str | None, port: int | None) -> set[str]:
    """What one finding contributes to its host's correlation keys."""
    keys = set()
    if rule_id:
        keys |= {rule_id.strip().lower(), rule_stem(rule_id)}
    if port is not None:
        keys.add(f"port:{int(port)}")
    return keys


def clean_tags(tags) -> list[str]:
    if isinstance(tags, str):
        tags = tags.split(",")
    out = {str(x).strip().lower()[:100] for x in (tags or []) if x is not None and str(x).strip()}
    return sorted(out)[:100]


def clamp(sev: str) -> str:
    return sev if sev in RANK else "INFO"


@dataclass
class Facts:
    scanner_severity: str
    port: int | None = None
    rule_id: str | None = None
    tags: set[str] = field(default_factory=set)
    exposure: str | None = None
    criticality: str | None = None
    host_keys: set[str] = field(default_factory=set)


@dataclass
class Rule:
    id: str
    name: str
    priority: int
    conditions: dict
    action: str
    target_severity: str
    enabled: bool = True
    created_at: str = ""


@dataclass
class Grade:
    severity: str
    source: str                         # SCANNER | RULE
    rule_id: str | None = None
    rule_name: str | None = None
    reason: str | None = None


def _lower_list(cond: dict, key: str) -> set[str]:
    return {str(x).strip().lower() for x in cond.get(key) or [] if str(x).strip()}


def _upper_list(cond: dict, key: str) -> set[str]:
    return {str(x).strip().upper() for x in cond.get(key) or [] if str(x).strip()}


def matches(cond: dict, f: Facts) -> bool:
    """Every condition given must hold (AND); within one list any value will do (OR), except
    `with_rule_ids_on_same_host`, which needs all of them. A rule with no condition matches
    nothing: the API refuses one, and this is the guard if a row is edited by hand."""
    cond = cond or {}
    if not any(cond.get(k) for k in CONDITION_KEYS):
        return False
    ports = {int(p) for p in cond.get("ports") or []}
    if ports and f.port not in ports:
        return False
    tids = _lower_list(cond, "template_ids")
    if tids and not ({(f.rule_id or "").strip().lower(), rule_stem(f.rule_id)} & tids):
        return False
    tags = _lower_list(cond, "tags_any")
    if tags and not (tags & {x.lower() for x in f.tags}):
        return False
    exp = _upper_list(cond, "exposure_in")
    if exp and f.exposure not in exp:
        return False
    crit = _upper_list(cond, "asset_criticality_in")
    if crit and f.criticality not in crit:
        return False
    sev = _upper_list(cond, "scanner_severity_in")
    if sev and f.scanner_severity not in sev:
        return False
    need = _lower_list(cond, "with_rule_ids_on_same_host")
    if need and not need <= f.host_keys:
        return False
    return True


def ordered(rules: list[Rule]) -> list[Rule]:
    return sorted(rules, key=lambda r: (r.priority, r.created_at or "", r.id))


def evaluate(f: Facts, rules: list[Rule]) -> Grade:
    """The effective grade of one finding. Pure: `rules` are the organisation's, any order."""
    scanner = clamp(f.scanner_severity)
    cur, decisive, steps, set_done = scanner, None, [], False
    for r in ordered(rules):
        if not r.enabled or r.action not in ACTIONS or r.target_severity not in RANK:
            continue
        if not matches(r.conditions, f):
            continue
        before = cur
        if r.action == "SET":
            if set_done:
                continue
            set_done = True
            cur = r.target_severity
        elif r.action == "RAISE_TO_AT_LEAST":
            if RANK[r.target_severity] < RANK[cur]:
                cur = r.target_severity
        elif RANK[r.target_severity] > RANK[cur]:                     # LOWER_TO_AT_MOST
            cur = r.target_severity
        if cur != before:
            decisive = r
            steps.append(f"{r.name}: {before} → {cur}")
    if cur == scanner or decisive is None:
        return Grade(severity=scanner, source="SCANNER")
    return Grade(severity=cur, source="RULE", rule_id=decisive.id, rule_name=decisive.name,
                 reason=f"Scanner said {scanner}. " + "; ".join(steps))


# ── built-ins and the rules of an organisation ──────────────────────────────────────────

def ensure_builtins(conn, tenant_id: str) -> None:
    """Seed any missing built-in rule for this organisation (lazily, like the privacy deadline
    policies: an organisation has none until it first ingests or opens the rules). A built-in an
    admin disabled or reprioritised is left as it is; built-ins cannot be deleted."""
    r = t("vuln_severity_rules")
    have = set(conn.execute(select(r.c.builtin_key).where(
        r.c.tenant_id == tenant_id, r.c.builtin_key.isnot(None))).scalars())
    missing = [b for b in BUILTIN_RULES if b["builtin_key"] not in have]
    if not missing:
        return
    now = now_iso()
    for b in missing:
        conn.execute(pg_insert(r).values(
            id=str(uuid.uuid4()), tenant_id=tenant_id, name=b["name"],
            description=b["description"], enabled=True, priority=b["priority"],
            conditions=b["conditions"], action=b["action"], target_severity=b["target_severity"],
            is_builtin=True, builtin_key=b["builtin_key"], created_at=now, updated_at=now)
            .on_conflict_do_nothing(index_elements=["tenant_id", "builtin_key"]))


def load_rules(conn, tenant_id: str, *, seed: bool = True) -> list[Rule]:
    if seed:
        ensure_builtins(conn, tenant_id)
    r = t("vuln_severity_rules")
    return [Rule(id=x["id"], name=x["name"], priority=x["priority"], conditions=x["conditions"] or {},
                 action=x["action"], target_severity=x["target_severity"], enabled=x["enabled"],
                 created_at=x["created_at"])
            for x in conn.execute(select(r).where(r.c.tenant_id == tenant_id)).mappings()]


# ── context: targets, assets and the hosts' other findings ──────────────────────────────

class Grader:
    """Loads an organisation's rules, scan targets and asset criticalities once, then grades
    any number of findings. `rules` overrides the stored set (a preview of a draft rule)."""

    def __init__(self, conn, tenant_id: str, rules: list[Rule] | None = None):
        self.tenant_id = tenant_id
        self.rules = ordered(rules if rules is not None else load_rules(conn, tenant_id))
        vt, a = t("vuln_scan_targets"), t("assets")
        self.hosts: dict[str, dict] = {}
        self.nets: list[tuple] = []
        for x in conn.execute(select(vt.c.kind, vt.c.value, vt.c.exposure, vt.c.asset_id)
                              .where(vt.c.tenant_id == tenant_id)).mappings():
            x = dict(x)
            if x["kind"] == "HOST":
                self.hosts.setdefault(x["value"].strip().lower(), x)
            elif x["kind"] == "URL":
                hn = (urlsplit(x["value"]).hostname or "").lower()
                if hn:
                    self.hosts.setdefault(hn, x)
            elif x["kind"] == "CIDR":
                try:
                    self.nets.append((ipaddress.ip_network(x["value"], strict=False), x))
                except ValueError:
                    continue
        self.nets.sort(key=lambda n: -n[0].prefixlen)       # the most specific network first
        self.criticality = {r["id"]: r["criticality"] for r in conn.execute(
            select(a.c.id, a.c.criticality).where(a.c.tenant_id == tenant_id)).mappings()}

    def target_for(self, ip: str | None, host: str | None) -> dict | None:
        for k in ((ip or "").strip().lower(), (host or "").strip().lower()):
            if k and k in self.hosts:
                return self.hosts[k]
        addr = _ip(ip) or _ip(host)
        if addr is not None:
            for net, x in self.nets:
                if addr.version == net.version and addr in net:
                    return x
        return None

    def facts(self, *, scanner_severity: str, port, rule_id, tags, ip, host, asset_id,
              host_keys: set[str] | None = None) -> Facts:
        tgt = self.target_for(ip, host)
        exposure = (tgt or {}).get("exposure") or infer_exposure(ip or host)
        crit = self.criticality.get(asset_id) if asset_id else None
        if crit is None and tgt and tgt.get("asset_id"):
            crit = self.criticality.get(tgt["asset_id"])
        return Facts(scanner_severity=scanner_severity, port=port, rule_id=rule_id,
                     tags=set(tags or []), exposure=exposure, criticality=crit,
                     host_keys=set(host_keys or set()))

    def grade(self, **kw) -> Grade:
        return evaluate(self.facts(**kw), self.rules)


def present_keys(conn, tenant_id: str, keys: set[str]) -> dict[str, set[str]]:
    """host key → correlation keys of the findings still present on it, from the register."""
    out: dict[str, set[str]] = {k: set() for k in keys}
    if not keys:
        return out
    v = t("vulnerabilities")
    ks = sorted(keys)
    for i in range(0, len(ks), 500):
        chunk = ks[i:i + 500]
        for r in conn.execute(select(v.c.ip_address, v.c.host, v.c.rule_id, v.c.port).where(
                v.c.tenant_id == tenant_id, v.c.status.in_(PRESENT_STATUSES),
                or_(func.lower(v.c.ip_address).in_(chunk), func.lower(v.c.host).in_(chunk)))).mappings():
            k = corr_key(r["ip_address"], r["host"])
            if k in out:
                out[k] |= host_facts(r["rule_id"], r["port"])
    return out


# ── writing a grade ─────────────────────────────────────────────────────────────────────

def grade_values(g: Grade, *, now: str | None = None) -> dict:
    return {"severity": g.severity, "severity_source": g.source, "severity_rule_id": g.rule_id,
            "severity_reason": g.reason,
            "severity_adjusted_at": (now or now_iso()) if g.source == "RULE" else None}


def _changed(row: dict, g: Grade) -> bool:
    return (row["severity"], row["severity_source"], row["severity_rule_id"],
            row["severity_reason"]) != (g.severity, g.source, g.rule_id, g.reason)


def _sla_values(row: dict, new_sev: str, days: dict) -> dict:
    """The effective grade moved: a new due date, unless set by hand or the row is not open.
    From first detection, as recompute_sla() does after a policy change."""
    from api.domain.vulnerabilities import sla_due
    if new_sev == row["severity"] or row["sla_overridden"] or row["status"] not in OPEN_STATUSES:
        return {}
    return {"sla_due_at": sla_due(row["first_seen_at"], days[new_sev])}


def _grade_rows(conn, grader: Grader, rows: list[dict], keys: dict[str, set[str]]):
    """(row, grade) for every row whose grade would change."""
    out = []
    for row in rows:
        if row["severity_source"] == "MANUAL":
            continue
        g = grader.grade(scanner_severity=row["scanner_severity"], port=row["port"],
                         rule_id=row["rule_id"], tags=row["rule_tags"], ip=row["ip_address"],
                         host=row["host"], asset_id=row["asset_id"],
                         host_keys=keys.get(corr_key(row["ip_address"], row["host"]), set()))
        if _changed(row, g):
            out.append((row, g))
    return out


def _apply(conn, tenant_id: str, changes, days: dict) -> None:
    v = t("vulnerabilities")
    now = now_iso()
    for row, g in changes:
        conn.execute(update(v).where(v.c.id == row["id"], v.c.tenant_id == tenant_id).values(
            **grade_values(g, now=now), **_sla_values(row, g.severity, days)))


def regrade_hosts(conn, tenant_id: str, grader: Grader, host_keys: set[str], days: dict) -> list[str]:
    """Ingest's second pass: re-grade every open, non-manual finding on these hosts now that the
    whole batch is in the register. Returns the ids that changed."""
    if not host_keys:
        return []
    v = t("vulnerabilities")
    keys = present_keys(conn, tenant_id, host_keys)
    ks = sorted(host_keys)
    rows = []
    for i in range(0, len(ks), 500):
        chunk = ks[i:i + 500]
        rows += [dict(r) for r in conn.execute(select(v).where(
            v.c.tenant_id == tenant_id, v.c.status.in_(OPEN_STATUSES),
            v.c.severity_source != "MANUAL",
            or_(func.lower(v.c.ip_address).in_(chunk), func.lower(v.c.host).in_(chunk)))).mappings()]
    seen, uniq = set(), []
    for r in rows:
        if r["id"] not in seen and corr_key(r["ip_address"], r["host"]) in host_keys:
            seen.add(r["id"])
            uniq.append(r)
    changes = _grade_rows(conn, grader, uniq, keys)
    _apply(conn, tenant_id, changes, days)
    return [row["id"] for row, _g in changes]


def regrade(conn, tenant_id: str, *, apply: bool, rules: list[Rule] | None = None,
            sample: int = 100) -> dict:
    """Re-evaluate every open, non-manual finding against the rules (the stored ones, or `rules`
    for a preview of a draft). `apply=False` is the preview: what would change, nothing written."""
    from api.domain.vulnerabilities import sla_days
    v = t("vulnerabilities")
    grader = Grader(conn, tenant_id, rules=rules)
    names = {x.id: x.name for x in grader.rules}
    rows = [dict(x) for x in conn.execute(select(v).where(
        v.c.tenant_id == tenant_id, v.c.status.in_(OPEN_STATUSES)).order_by(v.c.id)).mappings()]
    manual = sum(1 for x in rows if x["severity_source"] == "MANUAL")
    keys = present_keys(conn, tenant_id, {corr_key(x["ip_address"], x["host"]) for x in rows} - {""})
    changes = _grade_rows(conn, grader, rows, keys)
    if apply:
        days = sla_days(conn, tenant_id)
        for i in range(0, len(changes), 500):
            _apply(conn, tenant_id, changes[i:i + 500], days)
    transitions: dict[str, int] = {}
    for row, g in changes:
        if row["severity"] != g.severity:
            k = f"{row['severity']}→{g.severity}"
            transitions[k] = transitions.get(k, 0) + 1
    return {
        "open": len(rows), "manual_kept": manual,
        "changed": sum(1 for row, g in changes if row["severity"] != g.severity),
        "reasons_changed": sum(1 for row, g in changes if row["severity"] == g.severity),
        "transitions": dict(sorted(transitions.items())),
        "items": [{"id": row["id"], "title": row["title"], "host": row["host"],
                   "ip_address": row["ip_address"], "port": row["port"],
                   "from": row["severity"], "to": g.severity,
                   "scanner_severity": row["scanner_severity"],
                   "rule_id": g.rule_id, "rule_name": names.get(g.rule_id) if g.rule_id else None,
                   "reason": g.reason}
                  for row, g in changes if row["severity"] != g.severity][:sample],
    }


def regrade_one(conn, tenant_id: str, row: dict) -> Grade:
    """A single finding's rule grade now (used to RESET a manual grade back to the rules)."""
    grader = Grader(conn, tenant_id)
    k = corr_key(row["ip_address"], row["host"])
    keys = present_keys(conn, tenant_id, {k} - {""})
    return grader.grade(scanner_severity=row["scanner_severity"], port=row["port"],
                        rule_id=row["rule_id"], tags=row["rule_tags"], ip=row["ip_address"],
                        host=row["host"], asset_id=row["asset_id"], host_keys=keys.get(k, set()))
