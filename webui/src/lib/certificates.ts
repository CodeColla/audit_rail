/** Shapes and display vocabulary for #68 certificates, licences and subscriptions. The badge
 *  itself always comes from the API (`badge`), never computed here, so the UI cannot drift from
 *  the expiry report or the alert job. */

export type CertKind = "TLS_CERTIFICATE" | "SOFTWARE_LICENSE" | "SUBSCRIPTION" | "OTHER";
export type CertBadge =
  | "expired" | "expiring_30" | "expiring_60" | "expiring_90" | "valid" | "no_expiry"
  | "renewed" | "retired";

export type Certificate = {
  id: string; name: string; kind: CertKind;
  issuer_vendor: string | null; vendor_third_party_id: string | null; vendor_name: string | null;
  version: string | null; reference: string | null; common_name: string | null;
  subject_alt_names: string[]; seats: number | null;
  start_date: string | null; expiry_date: string | null;
  renewal_owner_person_id: string | null; renewal_owner_name: string | null;
  lifecycle_status: "ACTIVE" | "RENEWED" | "RETIRED"; renewed_by_id: string | null;
  auto_renew: boolean; cost_amount: number | string | null; cost_currency: string | null;
  notes: string | null; file_id: string | null;
  badge: CertBadge; days_left: number | null;
  asset_ids: string[]; data_item_ids: string[];
  asset_count: number; data_item_count: number; linked_count: number;
  created_at: string; updated_at: string;
};

export type ChainLink = {
  id: string; name: string; version: string | null; expiry_date: string | null;
  lifecycle_status: string; badge: CertBadge;
};

export type CertificateDetail = Certificate & {
  assets: { id: string; name: string; asset_type: string; criticality: string | null; hostname: string | null }[];
  data_items: { id: string; name: string; classification: string }[];
  renewed_by: ChainLink | null;
  renews: ChainLink[];
  alerts: { expiry_date: string; threshold_days: number; notified_at: string }[];
  file: { id: string; original_name: string; mime_type: string | null; size_bytes: number | null } | null;
};

export type CertSummary = Record<CertBadge | "total", number>;

export const KIND_LABEL: Record<CertKind, string> = {
  TLS_CERTIFICATE: "TLS certificate", SOFTWARE_LICENSE: "Software licence",
  SUBSCRIPTION: "Subscription", OTHER: "Other",
};
export const KINDS = Object.keys(KIND_LABEL) as CertKind[];

export const BADGE_LABEL: Record<CertBadge, string> = {
  expired: "Expired", expiring_30: "Expiring ≤30d", expiring_60: "Expiring ≤60d",
  expiring_90: "Expiring ≤90d", valid: "Valid", no_expiry: "No expiry",
  renewed: "Renewed", retired: "Retired",
};
export const BADGES = Object.keys(BADGE_LABEL) as CertBadge[];

/** Pill tones per §6.3: expired and ≤30 are bad, ≤60/≤90 warn, valid ok, the rest neutral. */
export const BADGE_TONE: Record<CertBadge, string> = {
  expired: "bad", expiring_30: "bad", expiring_60: "warn", expiring_90: "warn", valid: "ok",
  no_expiry: "na", renewed: "na", retired: "na",
};

export const fmtDate = (iso: string | null | undefined) => (iso ? iso.slice(0, 10) : "—");

export function daysLeftText(d: number | null): string {
  if (d == null) return "";
  if (d < 0) return `${-d} day${d === -1 ? "" : "s"} ago`;
  if (d === 0) return "today";
  return `in ${d} day${d === 1 ? "" : "s"}`;
}
