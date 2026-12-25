"""AuditRail's own osquery compliance packs for Fleet (#56).

Fleet's CIS policy libraries are Fleet Premium; the bundled Fleet is free Fleet, so these are
AuditRail-authored SQL, applied through the Fleet REST API by the `fleet` connector:

  • POLICIES are pass/fail (a Fleet policy passes when its query returns at least one row).
    Their per-host results become `host_check_results`.
  • QUERIES are scheduled daily with `logging: snapshot`, so Fleet keeps their latest result
    per host as a query report. Those rows become evidence snapshots and the Server drawer's
    ports / admins / antivirus / FIM sections.

Every name starts with NAME_PREFIX. That is the idempotency key: applying the packs twice
creates nothing new and only rewrites an AuditRail item whose SQL changed; anything an admin
created in Fleet under another name is never touched.

Caveats an auditor should hear rather than discover (see _docker/AGENT.md):
  • Linux failed logins: osquery cannot read btmp, so the query reads `syslog_events`, which
    needs osquery's syslog pipe. Coverage is best-effort.
  • FIM is a daily hash snapshot of a fixed list of files, not real-time `file_events`.
  • Linux has no standard antivirus table; AV is detected by a known daemon's process.
"""

from __future__ import annotations

from dataclasses import dataclass

NAME_PREFIX = "AuditRail · "
#: Daily. Fleet's minimum is 1 s, but a compliance snapshot needs nothing finer.
QUERY_INTERVAL_SECONDS = 86400

PLATFORMS = ("linux", "windows", "darwin")
_ALL = "darwin,linux,windows"


@dataclass(frozen=True)
class Policy:
    key: str                  # host_check_results.check_key
    name: str
    category: str             # host_check_results.category
    platform: str             # Fleet's comma list: "linux", "windows", "darwin" or several
    query: str
    description: str
    resolution: str

    @property
    def fleet_name(self) -> str:
        return NAME_PREFIX + self.name


@dataclass(frozen=True)
class Query:
    key: str
    name: str
    evidence_key: str         # which fleet.* evidence its report feeds
    platform: str
    query: str
    description: str

    @property
    def fleet_name(self) -> str:
        return NAME_PREFIX + self.name


_FIM_LINUX = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config",
              "/etc/hosts", "/etc/crontab", "/etc/pam.d/common-auth", "/etc/pam.d/system-auth")
_FIM_DARWIN = ("/etc/hosts", "/etc/sudoers", "/etc/ssh/sshd_config", "/etc/pam.d/sudo",
               "/etc/pam.d/login")
_FIM_WINDOWS = (r"C:\Windows\System32\drivers\etc\hosts",
                r"C:\Windows\System32\GroupPolicy\Machine\Registry.pol")
_LINUX_AV = ("clamd", "freshclam", "falcon-sensor", "wdavdaemon", "mdatp", "sentinelone",
             "SentinelAgent", "ds_agent", "savd", "cbagentd", "sophosav", "eset_daemon")
_XPROTECT_PLIST = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
_WIN_REG = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet"


def _in(values: tuple[str, ...]) -> str:
    return ", ".join("'" + v.replace("'", "''") + "'" for v in values)


POLICIES: tuple[Policy, ...] = (
    # ── CIS-lite hardening ──────────────────────────────────────────────────────────────
    Policy("cis.linux.ssh_root_login", "SSH root login disabled", "CIS", "linux",
           # OpenSSH's default (unset) is prohibit-password, so only an explicit yes fails;
           # a host without sshd passes.
           "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM augeas WHERE path = '/etc/ssh/sshd_config' "
           "AND label = 'PermitRootLogin' AND lower(value) NOT IN "
           "('no', 'prohibit-password', 'without-password', 'forced-commands-only'));",
           "sshd refuses password logins as root (CIS 5.2.x), or sshd is not installed.",
           "Set PermitRootLogin no in /etc/ssh/sshd_config and reload sshd."),
    Policy("cis.linux.ssh_password_auth", "SSH password authentication disabled", "CIS", "linux",
           # Unset means yes in OpenSSH, so it must be explicitly no — unless sshd is absent.
           "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM file WHERE path = '/etc/ssh/sshd_config') "
           "OR EXISTS (SELECT 1 FROM augeas WHERE path = '/etc/ssh/sshd_config' "
           "AND label = 'PasswordAuthentication' AND lower(value) = 'no');",
           "sshd accepts keys only, or sshd is not installed.",
           "Set PasswordAuthentication no in /etc/ssh/sshd_config and reload sshd."),
    Policy("cis.linux.aslr", "Address space layout randomisation enabled", "CIS", "linux",
           "SELECT 1 FROM system_controls WHERE name = 'kernel.randomize_va_space' AND current_value = '2';",
           "Full ASLR (kernel.randomize_va_space = 2).",
           "Set kernel.randomize_va_space = 2 in /etc/sysctl.d/ and run sysctl --system."),
    Policy("cis.linux.firewall", "Host firewall has rules loaded", "CIS", "linux",
           "SELECT 1 FROM iptables WHERE policy IN ('DROP', 'REJECT') OR target IN ('DROP', 'REJECT') LIMIT 1;",
           "iptables/nftables (via iptables-nft) drops or rejects something.",
           "Enable ufw, firewalld or an nftables ruleset with a default-deny inbound policy."),
    Policy("cis.windows.bitlocker", "BitLocker protects the system drive", "CIS", "windows",
           "SELECT 1 FROM bitlocker_info WHERE drive_letter = 'C:' AND protection_status = 1;",
           "The system volume is encrypted with protection on.",
           "Turn on BitLocker for C: (manage-bde -on C:)."),
    Policy("cis.windows.firewall", "Windows Firewall healthy", "CIS", "windows",
           "SELECT 1 FROM windows_security_center WHERE firewall = 'Good';",
           "Security Center reports the firewall as healthy.",
           "Enable Windows Defender Firewall for every profile."),
    Policy("cis.windows.uac", "User Account Control enabled", "CIS", "windows",
           "SELECT 1 FROM registry WHERE path = 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows"
           "\\CurrentVersion\\Policies\\System\\EnableLUA' AND data = '1';",
           "UAC (EnableLUA) is on.",
           "Set EnableLUA to 1 by Group Policy and restart."),
    Policy("cis.windows.smb1", "SMBv1 server disabled", "CIS", "windows",
           "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM registry WHERE path = '" + _WIN_REG +
           "\\Services\\LanmanServer\\Parameters\\SMB1' AND data = '1');",
           "The legacy SMBv1 server is not enabled.",
           "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol."),
    Policy("cis.darwin.filevault", "FileVault enabled", "CIS", "darwin",
           "SELECT 1 FROM disk_encryption WHERE user_uuid IS NOT '' AND filevault_status = 'on' LIMIT 1;",
           "The boot volume is encrypted with FileVault.",
           "Turn FileVault on in System Settings → Privacy & Security."),
    Policy("cis.darwin.sip", "System Integrity Protection enabled", "CIS", "darwin",
           "SELECT 1 FROM sip_config WHERE config_flag = 'sip' AND enabled = 1;",
           "SIP is on.", "Boot to recovery and run csrutil enable."),
    Policy("cis.darwin.firewall", "Application firewall enabled", "CIS", "darwin",
           "SELECT 1 FROM alf WHERE global_state >= 1;",
           "The macOS application firewall is on.",
           "Turn the firewall on in System Settings → Network → Firewall."),
    Policy("cis.darwin.gatekeeper", "Gatekeeper enabled", "CIS", "darwin",
           "SELECT 1 FROM gatekeeper WHERE assessments_enabled = 1;",
           "Gatekeeper assesses downloaded software.", "Run spctl --master-enable."),
    # ── OS / patch ──────────────────────────────────────────────────────────────────────
    Policy("patch.linux.auto_updates", "Automatic security updates installed", "PATCH", "linux",
           "SELECT 1 FROM deb_packages WHERE name = 'unattended-upgrades' "
           "UNION SELECT 1 FROM rpm_packages WHERE name IN ('dnf-automatic', 'yum-cron');",
           "unattended-upgrades (Debian/Ubuntu) or dnf-automatic/yum-cron (RHEL) is installed.",
           "Install and enable unattended-upgrades or dnf-automatic, or document your patch "
           "process (VP 3.a)."),
    Policy("patch.windows.auto_updates", "Windows Update not disabled by policy", "PATCH", "windows",
           "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM registry WHERE path = 'HKEY_LOCAL_MACHINE"
           "\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\\NoAutoUpdate' AND data = '1');",
           "No Group Policy turns automatic updates off.",
           "Remove NoAutoUpdate, or show WSUS/your patch tool as the documented process."),
    Policy("patch.darwin.auto_updates", "Critical updates install automatically", "PATCH", "darwin",
           "SELECT 1 FROM plist WHERE path = '/Library/Preferences/com.apple.SoftwareUpdate.plist' "
           "AND key = 'CriticalUpdateInstall' AND value = 1;",
           "Security responses and system files install automatically.",
           "System Settings → General → Software Update → Automatic updates."),
    # ── users ───────────────────────────────────────────────────────────────────────────
    Policy("users.linux.single_uid0", "Only root has UID 0", "USERS", "linux",
           "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM users WHERE uid = 0 AND username <> 'root');",
           "No second superuser account.", "Remove or renumber any other UID 0 account."),
    Policy("users.darwin.guest_disabled", "macOS guest account disabled", "USERS", "darwin",
           "SELECT 1 FROM plist WHERE path = '/Library/Preferences/com.apple.loginwindow.plist' "
           "AND key = 'GuestEnabled' AND value = 0;",
           "The guest login is off.", "System Settings → Users & Groups → Guest User: off."),
    Policy("users.windows.guest_disabled", "Windows guest account disabled", "USERS", "windows",
           "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM users WHERE username = 'Guest' "
           "AND type = 'local' AND description NOT LIKE '%disabled%');",
           "The built-in Guest account is not usable.", "net user Guest /active:no"),
    # ── antivirus ───────────────────────────────────────────────────────────────────────
    Policy("av.windows.enabled", "Antivirus on and up to date", "AV", "windows",
           "SELECT 1 FROM windows_security_products WHERE type = 'Antivirus' AND state = 'On' "
           "AND signatures_up_to_date = 1;",
           "Security Center reports an antivirus that is on with current signatures.",
           "Turn on Microsoft Defender or your EDR, and let its signatures update from your "
           "internal update server."),
    Policy("av.linux.running", "Antivirus / EDR daemon running", "AV", "linux",
           f"SELECT 1 FROM processes WHERE name IN ({_in(_LINUX_AV)}) LIMIT 1;",
           "A known antivirus or EDR daemon is running (Linux has no standard AV table).",
           "Run ClamAV or your EDR agent, or record the compensating control."),
    Policy("av.darwin.xprotect", "XProtect present", "AV", "darwin",
           f"SELECT 1 FROM plist WHERE path = '{_XPROTECT_PLIST}' AND key = 'CFBundleShortVersionString';",
           "Apple's built-in malware definitions are installed.",
           "Re-enable background security updates."),
    # ── ports ───────────────────────────────────────────────────────────────────────────
    Policy("ports.no_cleartext", "No telnet or FTP listening", "PORTS", _ALL,
           "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM listening_ports WHERE port IN (21, 23) "
           "AND address NOT IN ('127.0.0.1', '::1'));",
           "No clear-text remote login or file transfer service is exposed.",
           "Stop telnetd/ftpd, or bind them to localhost."),
)

QUERIES: tuple[Query, ...] = (
    Query("os.linux", "OS version (Linux)", "fleet.os_patch_state", "linux",
          "SELECT name, version, major, minor, patch, build, platform, codename, arch "
          "FROM os_version;", "Distribution and kernel release."),
    Query("os.windows", "OS version and hotfixes (Windows)", "fleet.os_patch_state", "windows",
          "SELECT o.name, o.version, o.build, p.hotfix_id, p.installed_on FROM os_version o "
          "LEFT JOIN patches p;", "Windows build and installed hotfixes."),
    Query("os.darwin", "OS version (macOS)", "fleet.os_patch_state", "darwin",
          "SELECT name, version, major, minor, patch, build, arch FROM os_version;",
          "macOS release."),
    Query("users.linux", "Users and sudoers (Linux)", "fleet.users_sudoers", "linux",
          "SELECT 'user' AS kind, username AS name, CAST(uid AS TEXT) AS detail, shell AS extra "
          "FROM users WHERE shell NOT LIKE '%nologin' AND shell NOT LIKE '%false' "
          "UNION ALL SELECT 'sudoers', header, rule_details, source FROM sudoers "
          "UNION ALL SELECT 'admin_group', u.username, g.groupname, '' FROM users u "
          "JOIN user_groups ug ON ug.uid = u.uid JOIN groups g ON g.gid = ug.gid "
          "WHERE g.groupname IN ('sudo', 'wheel', 'admin');",
          "Interactive accounts, sudoers rules and sudo/wheel members."),
    Query("users.windows", "Local administrators (Windows)", "fleet.users_sudoers", "windows",
          "SELECT 'admin_group' AS kind, u.username AS name, g.groupname AS detail, u.type AS extra "
          "FROM users u JOIN user_groups ug ON ug.uid = u.uid JOIN groups g ON g.gid = ug.gid "
          "WHERE g.groupname = 'Administrators' "
          "UNION ALL SELECT 'user', username, CAST(uid AS TEXT), type FROM users WHERE type = 'local';",
          "Members of the local Administrators group and local accounts."),
    Query("users.darwin", "Admins and sudoers (macOS)", "fleet.users_sudoers", "darwin",
          "SELECT 'admin_group' AS kind, u.username AS name, g.groupname AS detail, u.shell AS extra "
          "FROM users u JOIN user_groups ug ON ug.uid = u.uid JOIN groups g ON g.gid = ug.gid "
          "WHERE g.groupname = 'admin' AND u.username NOT LIKE '\\_%' ESCAPE '\\' "
          "UNION ALL SELECT 'sudoers', header, rule_details, source FROM sudoers;",
          "Members of the admin group and sudoers rules."),
    Query("logins.linux", "Failed logins (Linux, best-effort)", "fleet.failed_logins", "linux",
          "SELECT datetime AS time, host, tag AS source, message FROM syslog_events "
          "WHERE message LIKE '%Failed password%' OR message LIKE '%authentication failure%' "
          "OR message LIKE '%Invalid user%';",
          "Failed SSH/PAM logins from syslog (needs osquery's syslog pipe)."),
    Query("logins.windows", "Failed logons (Windows event 4625)", "fleet.failed_logins", "windows",
          "SELECT datetime AS time, computer_name AS host, CAST(eventid AS TEXT) AS source, data AS message "
          "FROM windows_eventlog WHERE channel = 'Security' AND eventid = 4625 "
          "AND datetime > datetime('now', '-1 day');",
          "Failed logons in the last day from the Security log."),
    Query("logins.darwin", "Failed logins (macOS, best-effort)", "fleet.failed_logins", "darwin",
          "SELECT time, host, sender AS source, message FROM asl "
          "WHERE message LIKE '%authentication%fail%' OR message LIKE '%Failed to authenticate%';",
          "Authentication failures from the system log."),
    Query("fim.linux", "Key file hashes (Linux)", "fleet.fim_hashes", "linux",
          f"SELECT path, sha256 FROM hash WHERE path IN ({_in(_FIM_LINUX)});",
          "SHA-256 of authentication and remote-access configuration."),
    Query("fim.windows", "Key file hashes (Windows)", "fleet.fim_hashes", "windows",
          f"SELECT path, sha256 FROM hash WHERE path IN ({_in(_FIM_WINDOWS)});",
          "SHA-256 of the hosts file and machine policy."),
    Query("fim.darwin", "Key file hashes (macOS)", "fleet.fim_hashes", "darwin",
          f"SELECT path, sha256 FROM hash WHERE path IN ({_in(_FIM_DARWIN)});",
          "SHA-256 of authentication and remote-access configuration."),
    Query("ports", "Listening ports", "fleet.listening_ports", _ALL,
          "SELECT DISTINCT p.name AS process, lp.port, lp.protocol, lp.address "
          "FROM listening_ports lp LEFT JOIN processes p USING (pid) "
          "WHERE lp.port > 0 AND lp.address NOT IN ('127.0.0.1', '::1');",
          "Every port listening on a non-loopback address, with its process."),
    Query("av.windows", "Security products (Windows)", "fleet.av_status", "windows",
          "SELECT name, type, state, signatures_up_to_date FROM windows_security_products;",
          "Antivirus, firewall and antispyware products registered with Security Center."),
    Query("av.linux", "Antivirus / EDR processes (Linux)", "fleet.av_status", "linux",
          f"SELECT DISTINCT name, 'process' AS type, 'running' AS state, '' AS signatures_up_to_date "
          f"FROM processes WHERE name IN ({_in(_LINUX_AV)});",
          "Known antivirus and EDR daemons that are running."),
    Query("av.darwin", "XProtect version (macOS)", "fleet.av_status", "darwin",
          f"SELECT 'XProtect' AS name, 'definitions' AS type, value AS state, '' AS signatures_up_to_date "
          f"FROM plist WHERE path = '{_XPROTECT_PLIST}' AND key = 'CFBundleShortVersionString';",
          "The installed XProtect definitions version."),
)

#: The eight packs as an auditor reads them, for docs and the UI.
PACKS: tuple[tuple[str, str], ...] = (
    ("fleet.cis_posture", "CIS-lite hardening"),
    ("fleet.os_patch_state", "OS version and patch state"),
    ("fleet.host_inventory", "Host inventory and host CVEs"),
    ("fleet.users_sudoers", "Local users and sudoers"),
    ("fleet.failed_logins", "Failed SSH / Windows logins"),
    ("fleet.fim_hashes", "File-integrity hashes"),
    ("fleet.listening_ports", "Listening ports"),
    ("fleet.av_status", "Antivirus status"),
)

POLICY_BY_NAME = {p.fleet_name: p for p in POLICIES}
QUERY_BY_NAME = {q.fleet_name: q for q in QUERIES}
#: Which check categories each evidence key summarises.
EVIDENCE_CHECK_CATEGORIES = {
    "fleet.cis_posture": ("CIS",), "fleet.os_patch_state": ("PATCH",),
    "fleet.users_sudoers": ("USERS",), "fleet.av_status": ("AV",),
    "fleet.listening_ports": ("PORTS",),
}


def platform_family(platform: str | None) -> str:
    """Fleet reports a distro ("ubuntu", "rhel") as the platform; packs target families."""
    p = (platform or "").lower()
    if p == "windows":
        return "windows"
    if p in ("darwin", "macos"):
        return "darwin"
    return "linux" if p else ""


def policy_payload(p: Policy) -> dict:
    return {"name": p.fleet_name, "query": p.query, "description": p.description,
            "resolution": p.resolution, "platform": p.platform}


def query_payload(q: Query) -> dict:
    return {"name": q.fleet_name, "query": q.query, "description": q.description,
            "interval": QUERY_INTERVAL_SECONDS, "platform": q.platform, "logging": "snapshot",
            "observer_can_run": False, "automations_enabled": False, "discard_data": False}
