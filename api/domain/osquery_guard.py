"""Guardrails for custom osquery policy SQL (#92).

A custom check's query is pushed to the bundled Fleet as a global policy, so it runs on EVERY
enrolled host of its platforms, about hourly. That is why authoring is an Admin act (Decision 7)
and why the text is checked here before it is stored or pushed:

  • one statement only: `SELECT …` or `WITH … SELECT …`; no `;` except one trailing;
  • no write or schema keyword (INSERT, UPDATE, DELETE, REPLACE INTO, CREATE, DROP, ALTER, ATTACH,
    DETACH, PRAGMA, VACUUM) and no SQLite extension loader;
  • only core osquery tables (CORE_TABLES). Extension and ATC tables are refused, because their
    behaviour is whatever the extension or the Fleet config says it is;
  • tables with side effects are refused even though osquery ships them: `curl` and
    `curl_certificate` and the cloud-metadata tables (network egress), `carves` (uploads files to
    Fleet), `yara` with `sigurl` (fetches remote rules), and `file` / `hash` globbing from the root
    of a drive (walks the whole disk);
  • at most MAX_QUERY_BYTES.

Comments are stripped before the checks, and string literals are blanked for the keyword and
table checks, so `WHERE name LIKE '%delete%'` is fine and `/* SELECT */ DROP …` is not.

Pass/fail is Fleet's policy semantics: a host PASSES when the query returns at least one row.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

MAX_QUERY_BYTES = 8192

PASS_SEMANTICS = "The check passes on a host when the query returns at least one row."

DENY_KEYWORDS = ("INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "DROP", "ALTER", "ATTACH",
                 "DETACH", "PRAGMA", "VACUUM")
DENY_FUNCTIONS = ("load_extension", "writefile", "readfile", "fts3_tokenizer")

#: Tables osquery ships that have side effects beyond reading local state.
DENY_TABLES = {
    "curl": "makes network requests from every host",
    "curl_certificate": "makes network requests from every host",
    "carves": "uploads files from hosts to Fleet",
    "ec2_instance_metadata": "calls the cloud metadata service from every host",
    "ec2_instance_tags": "calls the cloud metadata service from every host",
    "azure_instance_metadata": "calls the cloud metadata service from every host",
    "azure_instance_tags": "calls the cloud metadata service from every host",
    "ycloud_instance_metadata": "calls the cloud metadata service from every host",
    "prometheus_metrics": "makes network requests from every host",
}

#: Read-only tables of osquery 5.x core (no extensions, no ATC). Table-valued SQLite functions
#: are allowed too (json_each, json_tree).
CORE_TABLES = frozenset("""
account_policy_data acpi_tables ad_config alf alf_exceptions alf_explicit_auths app_schemes
apparmor_events apparmor_profiles appcompat_shims apps apt_sources arp_cache asl augeas
authenticode authorization_mechanisms authorizations authorized_keys autoexec
background_activities_moderator battery bitlocker_info block_devices bpf_process_events
bpf_socket_events browser_plugins carbon_black_info certificates chassis_info
chocolatey_packages chrome_extension_content_scripts chrome_extensions connectivity cpu_info
cpu_time cpuid crashes crontab cups_destinations cups_jobs deb_packages default_environment
device_file device_firmware device_hash device_partitions disk_encryption disk_events disk_info
dns_cache dns_resolvers docker_container_envs docker_container_fs_changes
docker_container_labels docker_container_mounts docker_container_networks
docker_container_ports docker_container_processes docker_container_stats docker_containers
docker_image_history docker_image_labels docker_image_layers docker_images docker_info
docker_network_labels docker_networks docker_version docker_volume_labels docker_volumes
drivers es_process_events es_process_file_events etc_hosts etc_protocols etc_services
event_taps extended_attributes fan_speed_sensors file file_events firefox_addons gatekeeper
gatekeeper_approved_apps groups hardware_events hash homebrew_packages hvci_status ibridge_info
ie_extensions intel_me_info interface_addresses interface_details interface_ipv6
iokit_devicetree iokit_registry iptables kernel_extensions kernel_info kernel_keys
kernel_modules kernel_panics keychain_acls keychain_items known_hosts kva_speculative_info last
launchd launchd_overrides listening_ports lldp_neighbors load_average location_services
logged_in_users logical_drives logon_sessions magic managed_policies md_devices md_drives
md_personalities mdfind mdls memory_array_mapped_addresses memory_arrays
memory_device_mapped_addresses memory_devices memory_error_info memory_info memory_map mounts
msr nfs_shares npm_packages ntdomains ntfs_acl_permissions ntfs_journal_events nvram
oem_strings office_mru os_version osquery_events osquery_extensions osquery_flags osquery_info
osquery_packs osquery_registry osquery_schedule package_bom package_install_history
package_receipts password_policy patches pci_devices physical_disk_performance pipes
pkg_packages platform_info plist portage_keywords portage_packages portage_use power_sensors
powershell_events preferences prefetch process_envs process_events process_file_events
process_memory_map process_namespaces process_open_files process_open_pipes
process_open_sockets processes programs python_packages quicklook_cache registry routes
rpm_package_files rpm_packages running_apps safari_extensions sandboxes scheduled_tasks
screenlock seccomp_events secureboot security_profile_info selinux_events selinux_settings
services shadow shared_folders shared_memory shared_resources sharing_preferences
shell_history shellbags shimcache signature sip_config smart_drive_info smbios_tables
smc_keys socket_events ssh_configs startup_items sudoers suid_bin syslog_events
system_controls system_extensions system_info systemd_units temperature_sensors time
time_machine_backups time_machine_destinations tpm_info ulimit_info uptime usb_devices
user_events user_groups user_interaction_events user_ssh_keys userassist users video_info
virtual_memory_info wifi_networks wifi_status wifi_survey winbaseobj windows_crashes
windows_eventlog windows_events windows_firewall_rules windows_optional_features windows_search
windows_security_center windows_security_products windows_update_history wmi_bios_info
wmi_cli_event_consumers wmi_event_filters wmi_filter_consumer_binding
wmi_script_event_consumers xprotect_entries xprotect_meta xprotect_reports yara yara_events
yum_sources
""".split())
TABLE_FUNCTIONS = frozenset({"json_each", "json_tree"})

#: After one of these, a FROM list has ended.
_CLAUSE_END = frozenset({"where", "group", "order", "limit", "having", "union", "intersect",
                         "except", "on", "using", "join", "inner", "left", "right", "full",
                         "cross", "natural", "outer", "window", "select", ")"})
_WALKS_DISK = ("file", "hash")
#: '/', '/%', '/*', 'C:\%' … : a path pattern whose first segment is already a wildcard.
_ROOT_GLOB = re.compile(r"^(/|[a-z]:\\)[%*]", re.IGNORECASE)


class GuardError(ValueError):
    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass
class Checked:
    query: str                       # what is stored and pushed: trimmed, no trailing ';'
    sha256: str
    tables: list[str] = field(default_factory=list)


@dataclass
class _Token:
    kind: str                        # word | str | dq | punct
    text: str


def _tokens(sql: str) -> tuple[list[_Token], list[str]]:
    """Comments dropped; strings, double-quoted names and punctuation kept as tokens."""
    out: list[_Token] = []
    problems: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
        elif sql.startswith("--", i):
            j = sql.find("\n", i)
            i = n if j < 0 else j + 1
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            if j < 0:
                problems.append("a /* comment is never closed")
                break
            i = j + 2
        elif ch in ("'", '"', "`"):
            j, buf = i + 1, []
            while j < n:
                if sql[j] == ch:
                    if j + 1 < n and sql[j + 1] == ch:          # '' inside a literal
                        buf.append(ch)
                        j += 2
                        continue
                    break
                buf.append(sql[j])
                j += 1
            if j >= n:
                problems.append("a quoted string is never closed")
                break
            out.append(_Token("str" if ch == "'" else "dq", "".join(buf)))
            i = j + 1
        elif ch == "[":
            j = sql.find("]", i)
            if j < 0:
                problems.append("a [ is never closed")
                break
            out.append(_Token("dq", sql[i + 1:j]))
            i = j + 1
        elif ch.isalnum() or ch == "_":
            j = i
            while j < n and (sql[j].isalnum() or sql[j] in "_$"):
                j += 1
            out.append(_Token("word", sql[i:j]))
            i = j
        else:
            out.append(_Token("punct", ch))
            i += 1
    return out, problems


def _name(tok: _Token) -> str | None:
    return tok.text.lower() if tok.kind in ("word", "dq") else None


def _cte_names(toks: list[_Token]) -> set[str]:
    """`WITH x AS (`, `, y(a, b) AS (`: the names a FROM may use besides real tables."""
    names = set()
    for i, tok in enumerate(toks):
        if tok.kind not in ("word", "dq"):
            continue
        j = i + 1
        if j < len(toks) and toks[j].text == "(":                # column list
            depth = 0
            while j < len(toks):
                depth += toks[j].text == "("
                depth -= toks[j].text == ")"
                j += 1
                if depth == 0:
                    break
        if (j + 1 < len(toks) and toks[j].kind == "word" and toks[j].text.lower() == "as"
                and toks[j + 1].text == "("):
            names.add(tok.text.lower())
    return names


def _tables(toks: list[_Token]) -> list[tuple[str, int]]:
    """Every table source in FROM / JOIN clauses, including comma-separated sources after a join,
    a subquery or a parenthesized join. Subqueries are separate parenthesis levels."""
    out: list[tuple[str, int]] = []
    depth = 0
    active: set[int] = set()
    parens: list[bool] = []          # True when this parenthesis groups join sources
    expect = False
    ends = {"where", "group", "order", "limit", "having", "union", "intersect", "except", "window"}
    for i, tk in enumerate(toks):
        word = tk.text.lower() if tk.kind == "word" else ""
        punct = tk.text if tk.kind == "punct" else ""
        if expect:
            expect = False
            if punct == "(":
                nxt = toks[i + 1] if i + 1 < len(toks) else None
                subquery = nxt is not None and nxt.kind == "word" and nxt.text.lower() in ("select", "with", "values")
                depth += 1
                active.discard(depth)
                parens.append(not subquery)
                if not subquery:
                    active.add(depth)
                    expect = True
                continue
            if tk.kind in ("word", "dq", "str"):
                out.append((tk.text.lower(), i))
                continue
        if punct == "(":
            depth += 1
            active.discard(depth)
            parens.append(False)
        elif punct == ")":
            active.discard(depth)
            if parens:
                parens.pop()
            depth = max(0, depth - 1)
        elif word in ("from", "join"):
            active.add(depth)
            expect = True
        elif word in ends:
            active.discard(depth)
        elif punct == "," and depth in active:
            expect = True
    return out


def check(query: str | None) -> Checked:
    """The stored form of a query, or GuardError listing every problem found."""
    raw = (query or "").strip()
    if not raw:
        raise GuardError(["the query is empty"])
    if len(raw.encode("utf-8")) > MAX_QUERY_BYTES:
        raise GuardError([f"the query is longer than {MAX_QUERY_BYTES // 1024} KB"])
    if "\x00" in raw:
        raise GuardError(["the query contains a NUL character"])
    stored = raw
    while stored.endswith(";"):
        stored = stored[:-1].rstrip()
    toks, problems = _tokens(raw)
    while toks and toks[-1].text == ";":
        toks.pop()
        break
    if problems:
        raise GuardError(problems)
    if not toks:
        raise GuardError(["the query is only comments"])
    if any(tk.kind == "punct" and tk.text == ";" for tk in toks):
        problems.append("only one statement is allowed (no ';' except one at the end)")
    first = toks[0].text.upper() if toks[0].kind == "word" else ""
    if first not in ("SELECT", "WITH"):
        problems.append("the query must start with SELECT or WITH")
    elif first == "WITH" and not any(tk.kind == "word" and tk.text.upper() == "SELECT" for tk in toks):
        problems.append("a WITH query must end in a SELECT")

    for i, tk in enumerate(toks):
        if tk.kind != "word":
            continue
        up = tk.text.upper()
        nxt = toks[i + 1].text if i + 1 < len(toks) else ""
        if up in DENY_KEYWORDS:
            # replace(x, 'a', 'b') is SQLite's string function, not REPLACE INTO
            if up == "REPLACE" and nxt == "(":
                continue
            problems.append(f"{up} is not allowed: custom checks only read")
        elif tk.text.lower() in DENY_FUNCTIONS and nxt == "(":
            problems.append(f"{tk.text.lower()}() is not allowed")

    ctes = _cte_names(toks)
    names = []
    literals = [tk.text for tk in toks if tk.kind == "str"]
    # Refuse side-effect tables wherever they appear as identifiers, including as CTE names.
    for tk in toks:
        low = tk.text.lower()
        if tk.kind in ("word", "dq") and low in DENY_TABLES:
            problems.append(f"the {low} table is not allowed: it {DENY_TABLES[low]}")
    for name, idx in _tables(toks):
        if toks[idx].kind == "str":
            problems.append("table names must not be written as single-quoted strings")
            continue
        if name in ctes:
            continue
        if name in TABLE_FUNCTIONS:
            continue
        names.append(name)
        if name in DENY_TABLES:
            problems.append(f"the {name} table is not allowed: it {DENY_TABLES[name]}")
        elif name not in CORE_TABLES:
            problems.append(f"{name} is not a core osquery table (extension and ATC tables are "
                            "not allowed)")
    idents = {tk.text.lower() for tk in toks if tk.kind in ("word", "dq")}
    if ("yara" in idents or "yara_events" in idents) and any(
            tk.kind in ("word", "dq") and tk.text.lower() == "sigurl" for tk in toks):
        problems.append("yara with sigurl is not allowed: it fetches rules from a URL")
    if any(n in _WALKS_DISK for n in set(names) | idents) and any(_ROOT_GLOB.match(lit) for lit in literals):
        problems.append("file / hash patterns must not glob from the root of a drive (it walks "
                        "the whole disk on every host)")
    if problems:
        raise GuardError(list(dict.fromkeys(problems)))
    return Checked(query=stored, sha256=sha256(stored), tables=sorted(set(names)))


def problems(query: str | None) -> list[str]:
    try:
        check(query)
    except GuardError as e:
        return e.problems
    return []


def sha256(query: str) -> str:
    return hashlib.sha256(query.encode("utf-8")).hexdigest()
