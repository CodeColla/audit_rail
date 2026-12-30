// #85 — types and labels shared by the access register pages.

export type GrantStatus = "ACTIVE" | "PENDING_REVOKE" | "REVOKED";

export type Application = {
  id: string; name: string; description: string | null; category: string | null;
  asset_id: string | null; asset_name: string | null; third_party_id: string | null; third_party_name: string | null;
  business_owner_person_id: string | null; business_owner_name: string | null;
  technical_owner_person_id: string | null; technical_owner_name: string | null;
  criticality: string; auth_method: string | null; privileged_roles: string[]; status: "ACTIVE" | "RETIRED";
  review_frequency_months: number | null; last_reviewed_at: string | null;
  last_review: string | null; review_due: string | null; review_overdue: boolean;
  counts: { active: number; pending_revoke: number; privileged: number; unmatched: number; expired: number };
};

export type Grant = {
  id: string; application_id: string; application_name: string | null; application_status: string | null;
  person_id: string | null; person_name: string | null; person_inactive: boolean;
  account_name: string; email: string | null; role: string | null;
  privilege_level: string; access_type: string; mfa_status: string;
  last_login: string | null; granted_at: string | null; expires_at: string | null; revoked_at: string | null;
  status: GrantStatus; source: string; notes: string | null; privileged: boolean; expired: boolean;
};

export type GrantEvent = {
  id: string; kind: string; from_status: string | null; to_status: string | null;
  field_changes: Record<string, [unknown, unknown] | unknown>; actor_name: string | null;
  access_review_entry_id: string | null; reason: string | null; created_at: string;
};

export type GrantDetail = Grant & {
  events: GrantEvent[];
  reviews: { entry_id: string; decision: string; decided_at: string | null; revocation_actioned_at: string | null;
             campaign_id: string; campaign_name: string; campaign_status: string }[];
};

export const GRANT_STATUS_LABEL: Record<GrantStatus, string> = {
  ACTIVE: "Active", PENDING_REVOKE: "Pending revoke", REVOKED: "Revoked",
};
export const GRANT_STATUS_TONE: Record<GrantStatus, string> = {
  ACTIVE: "ok", PENDING_REVOKE: "warn", REVOKED: "na",
};
export const PRIVILEGE_LABEL: Record<string, string> = {
  STANDARD: "Standard", PRIVILEGED: "Privileged", ADMIN: "Admin",
};
export const ACCESS_TYPE_LABEL: Record<string, string> = {
  USER: "User", SERVICE_ACCOUNT: "Service account", SHARED: "Shared", TEMPORARY: "Temporary",
};
export const MFA_LABEL: Record<string, string> = {
  ENABLED: "MFA on", DISABLED: "MFA off", UNKNOWN: "MFA unknown",
};
export const CRITICALITY_TONE: Record<string, string> = {
  LOW: "na", MEDIUM: "info", HIGH: "warn", CRITICAL: "bad",
};
export const AUTH_LABEL: Record<string, string> = {
  SSO: "SSO", LDAP_AD: "LDAP / AD", LOCAL: "Local accounts", OTHER: "Other",
};
export const EVENT_LABEL: Record<string, string> = {
  CREATED: "Added", UPDATED: "Changed", STATUS: "Status", EXPIRY_NOTIFIED: "Expiry noticed",
};
