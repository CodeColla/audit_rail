/**
 * Shapes returned by /api/servers (#56). The inventory is every `integration_hosts` row, so a
 * server reported by Wazuh or Zabbix (#70) appears here exactly like a Fleet one.
 */

export type HostStatus = "ONLINE" | "OFFLINE" | "NEVER_SEEN" | "REMOVED";
export type PackageOs = "DEB" | "RPM" | "MSI" | "PKG";
export type CheckResult = "PASS" | "FAIL" | "UNKNOWN" | "NOT_APPLICABLE";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

/** What a host is (#97). `host_kind` is the connector's guess, rewritten every sync;
 * `host_kind_override` is a person's tag; `effective_kind` = override ?? guess, used everywhere. */
export type HostKind = "SERVER" | "WORKSTATION" | "NETWORK_DEVICE" | "CONTAINER_HOST" | "OTHER";

export type ServerRow = {
  id: string; external_id: string; hostname: string | null; ip_addresses: string[];
  host_kind: HostKind; host_kind_override: HostKind | null; effective_kind: HostKind; os_name: string | null; os_version: string | null; platform: string | null;
  agent_name: string | null; agent_version: string | null; status: HostStatus;
  first_seen_at: string | null; last_seen_at: string | null; asset_id: string | null;
  asset_name: string | null; source_type: string; connector_id: string;
  connector_name: string; connector_mode: "BUNDLED" | "EXTERNAL"; failing_checks: number;
};

/** How a package reaches Fleet (#96): the site's own 443 through the API's agent relay, or the
 * dedicated 8443 gateway. */
export type Transport = "MAIN_SITE" | "AGENT_PORT";
/** What a package trusts: the CA bundle shipped inside the agent, an uploaded company CA, or
 * AuditRail's internal CA (the 8443 gateway's). */
export type CaMode = "SYSTEM" | "CUSTOM" | "INTERNAL";

export type CaCert = { subject: string; sha256: string; not_after: string };

export type BundledState = {
  available: boolean; reason: string | null; enabled: boolean; connector_id: string | null;
  status: string | null; server_url: string | null; lan_host: string | null;
  public_url: string | null; agent_port: number;
  relay_enabled: boolean; main_site_url: string | null; main_site_problem: string | null;
  custom_ca_sha256: string | null; custom_ca_certs: CaCert[];
};

export type ServerSummary = {
  enrolled: number; online_24h: number; failing_checks: number; failing_hosts: number;
  by_kind: Record<HostKind, number>;
  critical_cves: number | null; cve_data_as_of: string | null; bundled: BundledState;
  failing_check_keys: { check_key: string; check_name: string; hosts: number }[];
  sources: string[];
};

export type Check = {
  check_key: string; check_name: string; result: CheckResult; checked_at: string;
  first_failed_at: string | null; detail: { resolution?: string | null } | null;
  severity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | null;          // [1.6.0 #92] custom checks only
};

export type HostCve = { cve: string; cvss_score: number | null; cve_published: string | null; software: string[] };

export type ServerDetail = ServerRow & {
  connector: { id: string; name: string; mode: string; connector_type: string; last_success_at: string | null } | null;
  asset: { id: string; name: string; hostname: string | null; ip_address: string | null } | null;
  checks: { category: string; label: string; checks: Check[] }[];
  check_counts: Record<CheckResult, number>;
  vulnerabilities: { source: "register" | "agent"; counts: Record<Severity, number>; cves: HostCve[] };
  reports: Record<string, { rows: Record<string, string>[]; changed_at: string | null; seen_at: string | null }>;
};

export type EnrollmentStatus = "BUILDING" | "READY" | "FAILED" | "REVOKED" | "EXPIRED";

export type Enrollment = {
  id: string; connector_id: string; label: string; package_os: PackageOs; os_label: string;
  lan_host: string | null; status: EnrollmentStatus; package_sha256: string | null;
  orbit_version: string | null; osquery_version: string | null; build_error: string | null;
  download_expires_at: string | null; max_downloads: number; download_count: number;
  downloads_left: number; last_downloaded_at: string | null; last_download_ip: string | null;
  created_by: string | null; created_at: string; revoked_at: string | null;
  package_filename: string | null;
  transport: Transport; fleet_url: string | null; ca_mode: CaMode; ca_sha256: string | null;
  /** The copy-box command with `{ref}` where `<tenant>.<token>` goes. */
  one_liner_template: string | null; one_liner_unavailable: string | null;
};

/** Only in the response that created the package or issued a new link; never stored. */
export type InstallLink = {
  token: string; ref: string; install_base: string; install_sh: string; install_ps1: string; ca_pem: string;
};

export type EnrollmentCreated = Enrollment & { link: InstallLink };

export const OS_OPTIONS: { os: PackageOs; label: string; hint: string }[] = [
  { os: "DEB", label: "Ubuntu / Debian", hint: ".deb · amd64" },
  { os: "RPM", label: "RHEL / Rocky / Alma", hint: ".rpm · x86_64" },
  { os: "MSI", label: "Windows Server", hint: ".msi · unsigned" },
  { os: "PKG", label: "macOS", hint: ".pkg · unsigned" },
];

export const KIND_LABEL: Record<HostKind, string> = {
  SERVER: "Server", WORKSTATION: "Workstation", NETWORK_DEVICE: "Network device",
  CONTAINER_HOST: "Container host", OTHER: "Other",
};
export const HOST_KINDS = Object.keys(KIND_LABEL) as HostKind[];

/** A 409 from POST /servers/{id}/asset when the register already has an asset with this
 * hostname: offer to link that one instead of creating a duplicate. */
export type AssetCandidate = { message: string; candidate_asset_id: string; candidate_asset_name: string };

export function assetCandidate(e: unknown): AssetCandidate | null {
  const d = (e as { response?: { status?: number; data?: { detail?: unknown } } })?.response;
  const detail = d?.status === 409 ? d.data?.detail : null;
  return detail && typeof detail === "object" && "candidate_asset_id" in detail ? (detail as AssetCandidate) : null;
}

export const STATUS_LABEL: Record<HostStatus, string> = {
  ONLINE: "Online", OFFLINE: "Offline", NEVER_SEEN: "Never seen", REMOVED: "Removed",
};
export const STATUS_TONE: Record<string, string> = {
  ONLINE: "ok", OFFLINE: "warn", NEVER_SEEN: "na", REMOVED: "na",
  BUILDING: "info", READY: "ok", FAILED: "bad", REVOKED: "na", EXPIRED: "na",
  PASS: "ok", FAIL: "bad", UNKNOWN: "na", NOT_APPLICABLE: "na",
  CRITICAL: "bad", HIGH: "bad", MEDIUM: "warn", LOW: "na", INFO: "na",
};
export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

export const REPORT_LABEL: Record<string, string> = {
  "fleet.os_patch_state": "OS & packages", "fleet.users_sudoers": "Admins & users",
  "fleet.failed_logins": "Failed logins", "fleet.fim_hashes": "File integrity (hashes)",
  "fleet.listening_ports": "Listening ports", "fleet.av_status": "Antivirus",
};

export const TRUST_LABEL: Record<CaMode, string> = {
  SYSTEM: "trusts the public CA bundle shipped with the agent",
  CUSTOM: "trusts your custom CA certificate",
  INTERNAL: "trusts AuditRail's internal agent CA",
};

/** "https://audit.example.com" → "443"; "https://10.0.0.5:8443" → "8443". */
export function urlPort(url: string | null | undefined): string {
  if (!url) return "—";
  try {
    const u = new URL(url);
    return u.port || (u.protocol === "https:" ? "443" : "80");
  } catch {
    return "—";
  }
}

/** Groups of four, so a fingerprint can be read out over the phone. */
export const fmtFingerprint = (hex: string) => hex.toUpperCase().match(/.{1,4}/g)?.join(" ") ?? hex;

export function fillRef(template: string, ref: string): string {
  return template.split("{ref}").join(ref);
}

export const fmtWhen = (iso: string | null | undefined) =>
  iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—";

export function ago(iso: string | null | undefined): string {
  if (!iso) return "never";
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 90) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400 * 2) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

export const osText = (s: Pick<ServerRow, "os_version" | "os_name" | "platform">) =>
  s.os_version || s.os_name || s.platform || "—";
