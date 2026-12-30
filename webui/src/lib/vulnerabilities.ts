/** Shapes and display vocabulary for #69 vulnerability management. SLA state, overdue and
 *  days-to-SLA always come from the API (`sla_state`, `days_to_sla`), never computed here, so the
 *  register, the exports and the SLA job cannot disagree. */

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type VulnStatus =
  | "OPEN" | "IN_PROGRESS" | "FIXED_PENDING_RETEST" | "CLOSED" | "RISK_ACCEPTED" | "FALSE_POSITIVE";
export type SlaState = "overdue" | "due_soon" | "ok" | "none" | "closed";
export type ScanStatus = "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED" | "CANCELLED";

export type Vulnerability = {
  id: string; fingerprint: string; title: string; rule_source: string; rule_id: string | null;
  cve_ids: string[]; severity: Severity; cvss_score: number | null; cvss_vector: string | null;
  description: string | null; remediation: string | null;
  host: string | null; ip_address: string | null; port: number | null; protocol: string | null;
  url: string | null; asset_id: string | null; asset_name: string | null;
  integration_host_id: string | null; owner_person_id: string | null; owner_name: string | null;
  sla_due_at: string | null; sla_overridden: boolean; sla_state: SlaState; days_to_sla: number | null;
  status: VulnStatus; first_seen_at: string; last_seen_at: string; last_scan_id: string | null;
  times_seen: number; reopened_count: number; closed_at: string | null; closed_reason: string | null;
  accepted_until: string | null; accept_reason: string | null; decision_note: string | null;
  notes: string | null;
  /** #95: `severity` is the effective grade (in context); this is the scanner's own. */
  scanner_severity: Severity; severity_source: SeveritySource; severity_rule_id: string | null;
  severity_rule_name: string | null; severity_reason: string | null; severity_adjusted_at: string | null;
  rule_tags: string[];
};

export type SeveritySource = "SCANNER" | "RULE" | "MANUAL";

export type VulnDetail = Vulnerability & {
  occurrences: { scan_id: string; scan_name: string; scan_source: string; seen_at: string;
    severity: Severity; cvss_score: number | null; raw_excerpt: string | null;
    /** #95: the grade that applied at that scan; null for sightings from before 1.6.0. */
    adjusted_severity: Severity | null; severity_reason: string | null }[];
  integration_host: { id: string; hostname: string | null; source_type: string; status: string } | null;
  controls: { id: string; code: string; statement: string }[];
  findings: { id: string; reference: string | null; title: string; status: string; due_at: string | null }[];
  risks: { id: string; reference: string | null; title: string; status: string; inherent_score: number | null }[];
  tasks: { id: string; title: string; status: string; next_due_at: string | null }[];
  evidence: { id: string; title: string; file_id: string | null; kind: "RETEST" | "REPORT" | "OTHER";
    mime_type: string | null; original_name: string | null; created_at: string }[];
  has_retest_evidence: boolean;
};

export type SevCount = { open: number; overdue: number };
export type VulnSummary = {
  by_severity: Record<Severity, SevCount>; open_total: number; overdue_total: number;
  due_soon_total: number; unassigned_open: number; by_status: Record<VulnStatus, number>;
  accepted_expiring_30d: number; last_scan_at: string | null; sla_days: Record<Severity, number | null>;
};

export type Scan = {
  id: string; name: string; source: string; profile: string | null; status: ScanStatus;
  progress_pct: number | null; scan_date: string; started_at: string | null; finished_at: string | null;
  report_evidence_id: string | null; tool_versions: Record<string, unknown>;
  counts: { received?: number; distinct?: number; new?: number; seen_again?: number; reopened?: number;
    closed?: number; adjusted?: number; by_severity?: Partial<Record<Severity, number>>;
    by_scanner_severity?: Partial<Record<Severity, number>> };
  error: string | null; created_by_name: string | null; created_at: string; schedule_id: string | null;
  covered_hosts: string[];
  /** #93: a CUSTOM scan's selection, with what the scanner resolved it to. */
  scope: (VaptScope & { index_version?: string | null; resolved_count?: number | null }) | null;
  scope_digest: string | null;
};

export type ScanDetailRow = Scan & {
  targets: { id: string; name: string; kind: string; value: string }[];
  report_evidence: { id: string; title: string; file_id: string | null } | null;
  findings: number;
};

export type Target = {
  id: string; name: string; kind: "HOST" | "CIDR" | "URL" | "IMAGE"; value: string;
  asset_id: string | null; asset_name: string | null; enabled: boolean; approved_by_name: string | null;
  approved_at: string; notes: string | null;
  /** #95: null = inferred from the IP (private ranges INTERNAL, anything else INTERNET). */
  exposure: Exposure | null;
};

export type Exposure = "INTERNET" | "DMZ" | "INTERNAL";
export const EXPOSURES: Exposure[] = ["INTERNET", "DMZ", "INTERNAL"];
export const EXPOSURE_LABEL: Record<Exposure, string> = { INTERNET: "Internet", DMZ: "DMZ", INTERNAL: "Internal" };

/** #95: an organisation's grading rules. */
export type RuleAction = "SET" | "RAISE_TO_AT_LEAST" | "LOWER_TO_AT_MOST";
export const RULE_ACTIONS: RuleAction[] = ["RAISE_TO_AT_LEAST", "LOWER_TO_AT_MOST", "SET"];
export const RULE_ACTION_LABEL: Record<RuleAction, string> = {
  RAISE_TO_AT_LEAST: "Raise to at least", LOWER_TO_AT_MOST: "Lower to at most", SET: "Set to",
};
export type Criticality = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export const CRITICALITIES: Criticality[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
export type RuleConditions = {
  ports?: number[]; template_ids?: string[]; tags_any?: string[]; exposure_in?: Exposure[];
  asset_criticality_in?: Criticality[]; scanner_severity_in?: Severity[];
  with_rule_ids_on_same_host?: string[];
};
export type SeverityRule = {
  id: string; name: string; description: string | null; enabled: boolean; priority: number;
  conditions: RuleConditions; action: RuleAction; target_severity: Severity; is_builtin: boolean;
  builtin_key: string | null; created_at: string; updated_at: string; applied_to_open: number;
};
export type RulesAnswer = {
  rules: SeverityRule[];
  defaults: { sensitive_ports: Record<string, string>; high_risk_ports: Record<string, string> };
};
export type RegradePreview = {
  open: number; manual_kept: number; changed: number; reasons_changed: number;
  transitions: Record<string, number>; draft?: boolean; changed_without_draft?: number;
  items: { id: string; title: string; host: string | null; ip_address: string | null; port: number | null;
    from: Severity; to: Severity; scanner_severity: Severity; rule_name: string | null; reason: string | null }[];
};

/** The tooltip on a severity that is not the scanner's: which rule, or the person's reason. */
export function sevWhy(v: Pick<Vulnerability, "severity_source" | "severity_rule_name" | "severity_reason">): string {
  if (v.severity_source === "MANUAL") return `Set by hand: ${v.severity_reason ?? ""}`.trim();
  if (v.severity_source === "RULE") return `Rule: ${v.severity_rule_name ?? "(deleted rule)"}`;
  return "";
}

export type Schedule = {
  id: string; name: string; profile: string; frequency: "WEEKLY" | "MONTHLY" | "QUARTERLY";
  next_run_at: string; last_run_at: string | null; enabled: boolean; target_ids: string[];
  scope: VaptScope | null;
};

export type SlaPolicy = { severity: Severity; days: number | null; default: number | null; overridden: boolean };

export type VaptStatus = {
  installed: boolean; enabled: boolean; connector_id: string | null; connector_status: string | null;
  health: { status: string; versions?: Record<string, string | null> } | null; health_error: string | null;
  profiles: { key: string; description: string }[];
};

/** #93: a CUSTOM selection. Templates carrying any tag or in any category (limited to the
 *  severities, if any; severities alone mean every template of those severities), plus each
 *  template picked by id. The scanner checks it against its own template index. */
export type VaptScope = {
  tags: string[]; severities: NucleiSeverity[]; categories: string[]; template_ids: string[];
};
export type NucleiSeverity = "info" | "low" | "medium" | "high" | "critical";
export const NUCLEI_SEVERITIES: NucleiSeverity[] = ["critical", "high", "medium", "low", "info"];
export const EMPTY_SCOPE: VaptScope = { tags: [], severities: [], categories: [], template_ids: [] };
export type NucleiTemplate = {
  id: string; name: string; severity: NucleiSeverity; tags: string[]; category: string;
  protocols: string[]; description: string;
};
export type TemplatePage = { index_version: string; total: number; offset: number; limit: number; items: NucleiTemplate[] };
export type TemplateFacets = {
  index_version: string; total: number; tags: { tag: string; count: number }[];
  categories: { category: string; count: number }[]; severities: { severity: NucleiSeverity; count: number }[];
  excluded: { reason: string; count: number }[]; unsafe_tags: string[];
};
export type ScopeResolution = { selection: VaptScope; resolved: number; network: boolean; index_version: string };
/** Above this many templates a custom scan is close to FULL; the picker says so. */
export const CUSTOM_LARGE = 500;
export const scopeEmpty = (s: VaptScope) =>
  !s.tags.length && !s.severities.length && !s.categories.length && !s.template_ids.length;
export function scopeSummary(s: VaptScope | null | undefined): string {
  if (!s) return "";
  const n = (k: number, one: string, many: string) => (k ? `${k} ${k === 1 ? one : many}` : "");
  return [n(s.template_ids.length, "template", "templates"), n(s.tags.length, "tag", "tags"),
    n(s.categories.length, "category", "categories"),
    s.severities.length ? `severity ${s.severities.join("/")}` : ""].filter(Boolean).join(", ");
}

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
export const SEV_LABEL: Record<Severity, string> = {
  CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", INFO: "Info",
};
/** Pill tone per severity. Critical and High are both "bad"; the label carries the difference. */
export const SEV_TONE: Record<Severity, string> = {
  CRITICAL: "bad", HIGH: "bad", MEDIUM: "warn", LOW: "info", INFO: "na",
};
export const SEV_TEXT: Record<Severity, string> = {
  CRITICAL: "text-bad", HIGH: "text-bad", MEDIUM: "text-warn", LOW: "text-info", INFO: "text-txt3",
};

export const STATUS_LABEL: Record<VulnStatus, string> = {
  OPEN: "Open", IN_PROGRESS: "In progress", FIXED_PENDING_RETEST: "Fixed — pending retest",
  CLOSED: "Closed", RISK_ACCEPTED: "Risk accepted", FALSE_POSITIVE: "False positive",
};
export const STATUSES = Object.keys(STATUS_LABEL) as VulnStatus[];
export const STATUS_TONE: Record<VulnStatus, string> = {
  OPEN: "bad", IN_PROGRESS: "warn", FIXED_PENDING_RETEST: "info", CLOSED: "ok",
  RISK_ACCEPTED: "na", FALSE_POSITIVE: "na",
};

export const SLA_LABEL: Record<SlaState, string> = {
  overdue: "Overdue", due_soon: "Due soon", ok: "Within SLA", none: "No SLA", closed: "—",
};
export const SLA_TONE: Record<SlaState, string> = {
  overdue: "bad", due_soon: "warn", ok: "ok", none: "na", closed: "na",
};

export const SCAN_TONE: Record<ScanStatus, string> = {
  QUEUED: "na", RUNNING: "info", COMPLETED: "ok", FAILED: "bad", CANCELLED: "na",
};

export const PROFILE_LABEL: Record<string, string> = {
  PORTS: "Ports", TLS_WEB: "TLS & web", FULL: "Full (non-intrusive)", CONTAINER_IMAGE: "Container image",
  CUSTOM: "Custom (handpicked templates)",
};

export const SOURCE_LABEL: Record<string, string> = {
  BUNDLED_VAPT: "Bundled scan", IMPORT_NESSUS: "Nessus import", IMPORT_OPENVAS: "OpenVAS import",
  IMPORT_BURP: "Burp import", IMPORT_NMAP: "Nmap import", IMPORT_NUCLEI: "Nuclei import",
  IMPORT_NAABU: "naabu import", IMPORT_TRIVY: "Trivy import", IMPORT_SARIF: "SARIF import",
  IMPORT_CSV: "CSV import", IMPORT_JSON: "JSON import", NESSUS_API: "Nessus", OPENVAS_API: "OpenVAS",
  FLEET: "Fleet",
};

export const CLOSED_REASON_LABEL: Record<string, string> = {
  NOT_DETECTED_ON_RESCAN: "Not detected on rescan", RETEST_VERIFIED: "Retest verified",
  FALSE_POSITIVE: "False positive",
};

export const fmtDate = (iso: string | null | undefined) => (iso ? iso.slice(0, 10) : "—");

export function where(v: Pick<Vulnerability, "host" | "ip_address" | "port" | "protocol">): string {
  const h = v.host || v.ip_address || "";
  if (!h) return "—";
  return v.port != null ? `${h}:${v.port}${v.protocol ? `/${v.protocol}` : ""}` : h;
}

export function slaText(v: Pick<Vulnerability, "days_to_sla" | "sla_due_at" | "status">): string {
  const d = v.days_to_sla;
  if (d == null) return v.sla_due_at ? fmtDate(v.sla_due_at) : "No SLA";
  if (d < 0) return `${-d}d overdue`;
  if (d === 0) return "due today";
  return `${d}d left`;
}
