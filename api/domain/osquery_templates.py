"""Ready-made custom checks (#92): typed parameters in, osquery policy SQL out, so an auditor who
does not write SQL can still build a check. Every rendered query goes through
api/domain/osquery_guard.py like hand-written SQL, and every template carries fixtures
(`fixtures`): table rows on which its query must pass or fail. tests/test_92_custom_checks.py
runs each one in SQLite, which is the dialect osquery speaks.

Fleet policy semantics apply: a host passes when the query returns at least one row.

Parameters are validated by type and pattern before rendering, and string values are also
quote-escaped, so a parameter can never carry SQL of its own.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable


class TemplateError(ValueError):
    pass


@dataclass(frozen=True)
class TParam:
    name: str
    label: str
    kind: str                                    # int | text | choice
    default: Any = None
    minimum: int | None = None
    maximum: int | None = None
    choices: tuple[tuple[str, str], ...] = ()    # (value, label)
    pattern: str | None = None
    help: str = ""

    def public(self) -> dict:
        return {"name": self.name, "label": self.label, "kind": self.kind, "default": self.default,
                "minimum": self.minimum, "maximum": self.maximum,
                "choices": [{"value": v, "label": lbl} for v, lbl in self.choices],
                "pattern": self.pattern, "help": self.help}


@dataclass(frozen=True)
class Fixture:
    params: dict
    tables: dict[str, tuple[tuple[str, ...], list[tuple]]]   # table → (columns, rows)
    passes: bool


@dataclass(frozen=True)
class Template:
    key: str
    name: str
    description: str
    params: tuple[TParam, ...]
    render_fn: Callable[[dict], str]
    platforms_fn: Callable[[dict], list[str]]
    title_fn: Callable[[dict], str]
    resolution_fn: Callable[[dict], str]
    severity: str = "MEDIUM"
    fixtures: tuple[Fixture, ...] = field(default_factory=tuple)

    def clean(self, raw: dict | None) -> dict:
        raw = dict(raw or {})
        unknown = sorted(set(raw) - {p.name for p in self.params})
        if unknown:
            raise TemplateError(f"{', '.join(unknown)} is not a setting of this template")
        out = {}
        for p in self.params:
            v = raw.get(p.name, p.default)
            if v is None or (isinstance(v, str) and not v.strip()):
                raise TemplateError(f"{p.label} is required")
            if p.kind == "int":
                try:
                    v = int(v)
                except (TypeError, ValueError):
                    raise TemplateError(f"{p.label} must be a whole number") from None
                if (p.minimum is not None and v < p.minimum) or (p.maximum is not None and v > p.maximum):
                    raise TemplateError(f"{p.label} must be between {p.minimum} and {p.maximum}")
            elif p.kind == "choice":
                v = str(v)
                if v not in {c for c, _l in p.choices}:
                    raise TemplateError(f"{p.label} must be one of "
                                        f"{', '.join(c for c, _l in p.choices)}")
            else:
                v = str(v).strip()
                if len(v) > 300 or (p.pattern and not re.fullmatch(p.pattern, v)):
                    raise TemplateError(f"{p.label} is not valid{': ' + p.help if p.help else ''}")
            out[p.name] = v
        return out

    def render(self, raw: dict | None) -> dict:
        params = self.clean(raw)
        return {"template_key": self.key, "template_params": params,
                "query": self.render_fn(params), "platforms": self.platforms_fn(params),
                "name": self.title_fn(params), "description": self.description,
                "resolution": self.resolution_fn(params), "severity": self.severity}

    def public(self) -> dict:
        return {"key": self.key, "name": self.name, "description": self.description,
                "severity": self.severity, "params": [p.public() for p in self.params]}


def _q(value: str) -> str:
    """A SQL string literal. Patterns already exclude quotes; this is the second lock."""
    return "'" + str(value).replace("'", "''") + "'"


# ── the templates ───────────────────────────────────────────────────────────────────────

_ATTEMPTS = TParam("max_attempts", "Lock after at most (failed attempts)", "int", 3, 1, 50,
                   help="0 would mean \"never lock\", so the minimum is 1.")
_PKG = r"[A-Za-z0-9][A-Za-z0-9+._ -]{0,127}"
_SERVICE = r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}"
_UNIX_PATH = r"/(?:[A-Za-z0-9._@+-]+/)*[A-Za-z0-9._@+-]+"
_REG_KEY = (r"HKEY_(?:LOCAL_MACHINE|USERS|CURRENT_CONFIG|CLASSES_ROOT)"
            r"(?:\\[A-Za-z0-9 ._(){}$&#@!+-]+)+")
_REG_NAME = r"[A-Za-z0-9 ._(){}$&#@!+-]{1,128}"
_REG_DATA = r"[A-Za-z0-9 ._:/\\(){}$&#@!+,=-]{0,256}"
_SYSCTL = r"[a-z0-9_]+(?:\.[a-z0-9_-]+)+"
_OS_SERVICE = (("windows", "Windows"), ("linux", "Linux"))
_OS_PACKAGE = (("linux", "Linux (deb or rpm)"), ("windows", "Windows"), ("darwin", "macOS"))


def _win_lockout(p):
    return ("SELECT 1 FROM security_profile_info "
            f"WHERE lockout_bad_count BETWEEN 1 AND {int(p['max_attempts'])};")


def _faillock(p):
    return ("SELECT 1 FROM augeas WHERE path = '/etc/security/faillock.conf' AND label = 'deny' "
            f"AND CAST(value AS INTEGER) BETWEEN 1 AND {int(p['max_attempts'])};")


def _service(p):
    if p["os"] == "windows":
        return f"SELECT 1 FROM services WHERE name = {_q(p['service'])} AND status = 'RUNNING';"
    unit = p["service"] if p["service"].endswith(".service") else p["service"] + ".service"
    return f"SELECT 1 FROM systemd_units WHERE id = {_q(unit)} AND active_state = 'active';"


def _registry(p):
    return (f"SELECT 1 FROM registry WHERE path = {_q(p['key'] + chr(92) + p['value_name'])} "
            f"AND data = {_q(p['expected'])};")


def _not_world_writable(p):
    return (f"SELECT 1 FROM file WHERE path = {_q(p['path'])} "
            "AND substr(mode, -1) NOT IN ('2', '3', '6', '7');")


def _package_found(p) -> str:
    name = _q(p["package"])
    if p["os"] == "windows":
        return f"SELECT 1 FROM programs WHERE name = {name}"
    if p["os"] == "darwin":
        return (f"SELECT 1 FROM apps WHERE name = {_q(p['package'] + '.app')} "
                f"OR bundle_name = {name}")
    return (f"SELECT 1 FROM deb_packages WHERE name = {name} "
            f"UNION SELECT 1 FROM rpm_packages WHERE name = {name}")


def _package(p):
    found = _package_found(p)
    if p["state"] == "installed":
        return found + ";"
    return f"SELECT 1 WHERE NOT EXISTS ({found});"


_OPS = {"eq": "=", "le": "<=", "ge": ">="}


def _sysctl(p):
    if p["op"] == "eq":
        return (f"SELECT 1 FROM system_controls WHERE name = {_q(p['name'])} "
                f"AND current_value = {_q(p['value'])};")
    if not re.fullmatch(r"-?\d{1,18}", p["value"]):
        raise TemplateError("Value must be a whole number for at most / at least")
    return (f"SELECT 1 FROM system_controls WHERE name = {_q(p['name'])} "
            f"AND CAST(current_value AS INTEGER) {_OPS[p['op']]} {int(p['value'])};")


_PKG_COLS = ("name", "version")
_APP_COLS = ("name", "bundle_name", "bundle_version")

TEMPLATES: tuple[Template, ...] = (
    Template(
        key="windows_lockout_threshold", name="Windows account lockout threshold",
        description="Windows locks an account after a few failed logins (the local security "
                    "policy's account lockout threshold).",
        params=(_ATTEMPTS,), render_fn=_win_lockout, platforms_fn=lambda p: ["windows"],
        title_fn=lambda p: f"Windows locks accounts after at most {p['max_attempts']} failed logins",
        resolution_fn=lambda p: ("Set Computer Configuration → Windows Settings → Security Settings "
                                 "→ Account Policies → Account Lockout Policy → Account lockout "
                                 f"threshold to between 1 and {p['max_attempts']} (by GPO for "
                                 "domain machines)."),
        severity="HIGH",
        fixtures=(
            Fixture({"max_attempts": 3}, {"security_profile_info": (("lockout_bad_count",), [(3,)])}, True),
            Fixture({"max_attempts": 3}, {"security_profile_info": (("lockout_bad_count",), [(10,)])}, False),
            Fixture({"max_attempts": 3}, {"security_profile_info": (("lockout_bad_count",), [(0,)])}, False),
        )),
    Template(
        key="linux_faillock_deny", name="Linux pam_faillock deny",
        description="pam_faillock locks an account after a few failed logins (deny = N in "
                    "/etc/security/faillock.conf, read with osquery's augeas table).",
        params=(_ATTEMPTS,), render_fn=_faillock, platforms_fn=lambda p: ["linux"],
        title_fn=lambda p: f"Linux pam_faillock locks after at most {p['max_attempts']} failed logins",
        resolution_fn=lambda p: (f"Set `deny = {p['max_attempts']}` (or lower, at least 1) in "
                                 "/etc/security/faillock.conf and make sure pam_faillock is in the "
                                 "PAM auth stack (authselect enable-feature with-faillock on RHEL)."),
        severity="HIGH",
        fixtures=(
            Fixture({"max_attempts": 3}, {"augeas": (("path", "label", "value"),
                    [("/etc/security/faillock.conf", "deny", "3")])}, True),
            Fixture({"max_attempts": 3}, {"augeas": (("path", "label", "value"),
                    [("/etc/security/faillock.conf", "deny", "5")])}, False),
            Fixture({"max_attempts": 3}, {"augeas": (("path", "label", "value"),
                    [("/etc/security/faillock.conf", "unlock_time", "600")])}, False),
        )),
    Template(
        key="service_running", name="Service is running",
        description="A named service is running (Windows services, Linux systemd units).",
        params=(TParam("os", "Operating system", "choice", "linux", choices=_OS_SERVICE),
                TParam("service", "Service name", "text", None, pattern=_SERVICE,
                       help="e.g. auditd, or WinDefend on Windows")),
        render_fn=_service, platforms_fn=lambda p: [p["os"]],
        title_fn=lambda p: f"{p['service']} is running",
        resolution_fn=lambda p: (f"Start {p['service']} and set it to start automatically "
                                 + ("(services.msc, Startup type Automatic)." if p["os"] == "windows"
                                    else "(systemctl enable --now).")),
        fixtures=(
            Fixture({"os": "linux", "service": "auditd"}, {"systemd_units": (("id", "active_state"),
                    [("auditd.service", "active")])}, True),
            Fixture({"os": "linux", "service": "auditd"}, {"systemd_units": (("id", "active_state"),
                    [("auditd.service", "inactive")])}, False),
            Fixture({"os": "windows", "service": "WinDefend"}, {"services": (("name", "status"),
                    [("WinDefend", "RUNNING")])}, True),
            Fixture({"os": "windows", "service": "WinDefend"}, {"services": (("name", "status"),
                    [("WinDefend", "STOPPED")])}, False),
        )),
    Template(
        key="registry_value_equals", name="Registry value equals",
        description="A Windows registry value holds the expected data.",
        params=(TParam("key", "Registry key", "text", None, pattern=_REG_KEY,
                       help=r"e.g. HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa"),
                TParam("value_name", "Value name", "text", None, pattern=_REG_NAME, help="e.g. LmCompatibilityLevel"),
                TParam("expected", "Expected data", "text", None, pattern=_REG_DATA, help="e.g. 5")),
        render_fn=_registry, platforms_fn=lambda p: ["windows"],
        title_fn=lambda p: f"Registry {p['value_name']} is {p['expected']}",
        resolution_fn=lambda p: (f"Set {p['key']}\\{p['value_name']} to {p['expected']}, by GPO "
                                 "where the machine is in a domain."),
        fixtures=(
            Fixture({"key": r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa",
                     "value_name": "LmCompatibilityLevel", "expected": "5"},
                    {"registry": (("path", "data"), [(
                        r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel", "5")])},
                    True),
            Fixture({"key": r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa",
                     "value_name": "LmCompatibilityLevel", "expected": "5"},
                    {"registry": (("path", "data"), [(
                        r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel", "3")])},
                    False),
        )),
    Template(
        key="file_not_world_writable", name="File is not world-writable",
        description="A file exists and others cannot write to it (Linux and macOS). A missing "
                    "file fails.",
        params=(TParam("path", "File path", "text", None, pattern=_UNIX_PATH,
                       help="an absolute path without wildcards, e.g. /etc/ssh/sshd_config"),),
        render_fn=_not_world_writable, platforms_fn=lambda p: ["linux", "darwin"],
        title_fn=lambda p: f"{p['path']} is not world-writable",
        resolution_fn=lambda p: f"Remove write access for others: chmod o-w {p['path']}.",
        fixtures=(
            Fixture({"path": "/etc/ssh/sshd_config"}, {"file": (("path", "mode"),
                    [("/etc/ssh/sshd_config", "0600")])}, True),
            Fixture({"path": "/etc/ssh/sshd_config"}, {"file": (("path", "mode"),
                    [("/etc/ssh/sshd_config", "0666")])}, False),
            Fixture({"path": "/etc/ssh/sshd_config"}, {"file": (("path", "mode"), [])}, False),
        )),
    Template(
        key="package_installed", name="Package installed / not installed",
        description="A software package is installed (an agent, a baseline tool) or is absent "
                    "(telnet, an unapproved tool).",
        params=(TParam("os", "Operating system", "choice", "linux", choices=_OS_PACKAGE),
                TParam("package", "Package name", "text", None, pattern=_PKG,
                       help="the exact package (Linux), program (Windows) or app (macOS) name"),
                TParam("state", "Passes when it is", "choice", "installed",
                       choices=(("installed", "installed"), ("absent", "not installed")))),
        render_fn=_package, platforms_fn=lambda p: [p["os"]],
        title_fn=lambda p: f"{p['package']} is {'installed' if p['state'] == 'installed' else 'not installed'}",
        resolution_fn=lambda p: (f"Install {p['package']} from your internal mirror."
                                 if p["state"] == "installed" else f"Uninstall {p['package']}."),
        fixtures=(
            Fixture({"os": "linux", "package": "auditd", "state": "installed"},
                    {"deb_packages": (_PKG_COLS, [("auditd", "1:3.0")]), "rpm_packages": (_PKG_COLS, [])}, True),
            Fixture({"os": "linux", "package": "audit", "state": "installed"},
                    {"deb_packages": (_PKG_COLS, []), "rpm_packages": (_PKG_COLS, [("audit", "3.1")])}, True),
            Fixture({"os": "linux", "package": "telnet", "state": "absent"},
                    {"deb_packages": (_PKG_COLS, [("bash", "5.1")]), "rpm_packages": (_PKG_COLS, [])}, True),
            Fixture({"os": "linux", "package": "telnet", "state": "absent"},
                    {"deb_packages": (_PKG_COLS, [("telnet", "0.17")]), "rpm_packages": (_PKG_COLS, [])}, False),
            Fixture({"os": "windows", "package": "Sysmon", "state": "installed"},
                    {"programs": (_PKG_COLS, [("Notepad++", "8")])}, False),
            Fixture({"os": "darwin", "package": "Santa", "state": "installed"},
                    {"apps": (_APP_COLS, [("Santa.app", "com.google.santa", "2024.1")])}, True),
        )),
    Template(
        key="kernel_parameter", name="Kernel parameter",
        description="A kernel parameter (sysctl, osquery's system_controls) has the expected value.",
        params=(TParam("name", "Parameter", "text", None, pattern=_SYSCTL, help="e.g. net.ipv4.ip_forward"),
                TParam("op", "Must be", "choice", "eq",
                       choices=(("eq", "equal to"), ("le", "at most"), ("ge", "at least"))),
                TParam("value", "Value", "text", None, pattern=r"[A-Za-z0-9 ._-]{1,64}", help="e.g. 0")),
        render_fn=_sysctl, platforms_fn=lambda p: ["linux"],
        title_fn=lambda p: f"{p['name']} {_OPS[p['op']]} {p['value']}",
        resolution_fn=lambda p: (f"Set {p['name']} in /etc/sysctl.d/ (for example "
                                 f"{p['name']} = {p['value']}) and run sysctl --system."),
        fixtures=(
            Fixture({"name": "net.ipv4.ip_forward", "op": "eq", "value": "0"},
                    {"system_controls": (("name", "current_value"), [("net.ipv4.ip_forward", "0")])}, True),
            Fixture({"name": "net.ipv4.ip_forward", "op": "eq", "value": "0"},
                    {"system_controls": (("name", "current_value"), [("net.ipv4.ip_forward", "1")])}, False),
            Fixture({"name": "kernel.randomize_va_space", "op": "ge", "value": "2"},
                    {"system_controls": (("name", "current_value"), [("kernel.randomize_va_space", "2")])}, True),
        )),
)

BY_KEY = {tpl.key: tpl for tpl in TEMPLATES}


def get(key: str) -> Template:
    tpl = BY_KEY.get(key)
    if tpl is None:
        raise TemplateError(f"unknown template {key}")
    return tpl


def render(key: str, params: dict | None) -> dict:
    return get(key).render(params)
