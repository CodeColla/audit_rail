/**
 * Shapes returned by /api/connectors (#36). The Connect form, the list and the detail page are
 * all driven by `ConnectorTypeDef`, so a new connector needs no change here — only, optionally,
 * a panel in `./panels/<type key>.tsx`.
 */

export type FieldDef = {
  name: string; label: string;
  type: "text" | "password" | "textarea" | "select" | "number" | "checkbox" | "url";
  required: boolean; secret: boolean; help: string | null; placeholder: string | null;
  options: { value: string; label: string }[];
  default: string | number | boolean | null;
  show_when: { field: string; values: string[] } | null;
};

export type EvidenceKeyDef = {
  key: string; title: string; description: string; evidence_type: string;
  suggested_control_codes: string[]; freshness_days: number;
};

export type Category = "SAAS_IDP" | "BUNDLED_TOOL" | "BYO_TOOL";

export type ConnectorTypeDef = {
  key: string; display_name: string; category: Category; description: string;
  modes: ("BUNDLED" | "EXTERNAL")[]; default_base_url: string | null; base_url_required: boolean;
  requires_setting: string | null;
  credential_fields: FieldDef[]; config_fields: FieldDef[]; evidence_keys: EvidenceKeyDef[];
  object_types: string[]; emits_hosts: boolean;
  min_interval_minutes: number; default_interval_minutes: number;
  setup_steps: string[]; docs_path: string | null; available: boolean;
  /** [1.4.0 #56] BUNDLED mode is offered to this organisation, and set up by its own pairing
   *  call (`bundled_setup_path`) rather than the Connect form. */
  bundled_available?: boolean; bundled_setup_path?: string | null;
};

export type SyncStatus = "RUNNING" | "SUCCEEDED" | "PARTIAL" | "FAILED";

export type Connector = {
  id: string; connector_type: string; name: string; mode: "BUNDLED" | "EXTERNAL";
  base_url: string | null; config: Record<string, unknown>;
  status: "DRAFT" | "ACTIVE" | "DISABLED" | "ERROR" | "DISCONNECTED";
  auto_sync: boolean; sync_interval_minutes: number;
  next_sync_at: string | null; last_sync_at: string | null; last_success_at: string | null;
  last_error_at: string | null; last_error: string | null; consecutive_failures: number;
  created_at: string; disconnected_at: string | null;
  credentials_set: boolean; credentials_hint: string | null;
  verify_tls: boolean; ca_pem: string | null;
  type_display_name: string; type_category: Category | null; type_installed: boolean;
  running: boolean;
  last_sync: { id: string; status: SyncStatus; trigger: string; started_at: string;
               finished_at: string | null; summary: string | null } | null;
  evidence_count?: number;
};

export type Sync = {
  id: string; trigger: "SCHEDULED" | "MANUAL" | "TEST"; status: SyncStatus;
  started_at: string; finished_at: string | null; actor_user_id: string | null;
  objects_seen: number; objects_changed: number; evidence_created: number;
  evidence_updated: number; hosts_upserted: number; error_count: number; summary: string | null;
};

export type SyncError = {
  id: string; sync_id: string | null; occurred_at: string; kind: string;
  http_status: number | null; endpoint: string | null; message: string;
};

export type ConnObject = {
  id: string; object_type: string; external_id: string; display_name: string | null;
  payload: unknown; first_seen_at: string; last_seen_at: string; last_changed_at: string;
  gone_at: string | null;
};

export type Host = {
  id: string; external_id: string; hostname: string | null; ip_addresses: string[];
  /** `host_kind` is the connector's guess; `effective_kind` adds a person's tag from Servers (#97). */
  host_kind: string; host_kind_override: string | null; effective_kind: string;
  os_name: string | null; os_version: string | null; platform: string | null;
  agent_name: string | null; agent_version: string | null; status: string;
  first_seen_at: string | null; last_seen_at: string | null; asset_id: string | null;
  checks: Record<string, number>;
};

export type CollectedEvidence = {
  id: string; title: string; evidence_type: string; issued_at: string | null;
  valid_until: string | null; status: string; evidence_key: string; description: string | null;
  first_collected_at: string; last_collected_at: string; source_ref: string | null;
  linked_controls: { id: string; code: string }[];
  suggested_controls: { code: string; control_id: string | null; linked: boolean }[];
  summary: Record<string, unknown> | null; snapshot_count: number;
};

/** What a per-type panel (`./panels/<type key>.tsx`, default export) receives. */
export type PanelProps = {
  connector: Connector;
  type: ConnectorTypeDef | undefined;
  evidence: CollectedEvidence[];
};

export const CATEGORY_LABEL: Record<Category, string> = {
  SAAS_IDP: "SaaS & identity", BUNDLED_TOOL: "Bundled tools", BYO_TOOL: "Your own servers",
};

export const STATUS_TONE: Record<string, string> = {
  ACTIVE: "ok", DRAFT: "na", DISABLED: "na", ERROR: "bad", DISCONNECTED: "na",
  SUCCEEDED: "ok", PARTIAL: "warn", FAILED: "bad", RUNNING: "info",
};

export const INTERVALS: { minutes: number; label: string }[] = [
  { minutes: 15, label: "15 minutes" }, { minutes: 30, label: "30 minutes" },
  { minutes: 60, label: "hour" }, { minutes: 360, label: "6 hours" },
  { minutes: 720, label: "12 hours" }, { minutes: 1440, label: "day" },
  { minutes: 10080, label: "week" },
];

export const intervalLabel = (m: number) =>
  INTERVALS.find((i) => i.minutes === m)?.label ?? `${m} minutes`;

export const when = (iso: string | null | undefined) =>
  iso ? iso.replace("T", " ").replace(/(\.\d+)?Z$/, " UTC") : "—";

/** "3 min ago" / "in 2 h". Falls back to the absolute time past a week. */
export function relative(iso: string | null | undefined): string {
  if (!iso) return "—";
  const t = Date.parse(iso.length === 10 ? `${iso}T00:00:00Z` : iso);
  if (Number.isNaN(t)) return iso;
  const diff = t - Date.now();
  const abs = Math.abs(diff) / 1000;
  const fmt = (n: number, unit: string) => (diff < 0 ? `${n} ${unit} ago` : `in ${n} ${unit}`);
  if (abs < 60) return diff < 0 ? "just now" : "in under a minute";
  if (abs < 3600) return fmt(Math.round(abs / 60), "min");
  if (abs < 86400) return fmt(Math.round(abs / 3600), "h");
  if (abs < 7 * 86400) return fmt(Math.round(abs / 86400), "d");
  return when(iso);
}

export function duration(start: string, end: string | null): string {
  if (!end) return "—";
  const s = (Date.parse(end) - Date.parse(start)) / 1000;
  if (Number.isNaN(s)) return "—";
  return s < 60 ? `${s.toFixed(s < 10 ? 1 : 0)} s` : `${Math.round(s / 60)} min`;
}

export const titleCase = (s: string) => s.charAt(0) + s.slice(1).toLowerCase();
