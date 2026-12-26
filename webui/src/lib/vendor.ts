/** #35 — vendor assessments: shared types and labels for the staff pages. */

export type Tier = 1 | 2 | 3;
export type QStatus = "DRAFT" | "SENT" | "SUBMITTED" | "REVIEWED" | "CANCELLED";
export type LinkState = "none" | "live" | "expired" | "revoked" | "used";
export type Outcome = "PASS" | "PASS_WITH_ACTIONS" | "FAIL";

export const VA = "/vendor-assessments";
export const fmtDate = (iso: string | null | undefined) => (iso ? iso.slice(0, 10) : "—");

export const STATUS_LABEL: Record<QStatus, string> = {
  DRAFT: "Draft", SENT: "Sent", SUBMITTED: "Submitted", REVIEWED: "Reviewed", CANCELLED: "Cancelled",
};
export const STATUS_TONE: Record<QStatus, string> = {
  DRAFT: "draft", SENT: "info", SUBMITTED: "warn", REVIEWED: "ok", CANCELLED: "na",
};
export const LINK_LABEL: Record<LinkState, string> = {
  none: "No link", live: "Link live", expired: "Link expired", revoked: "Link withdrawn", used: "Submitted",
};
export const OUTCOME_LABEL: Record<Outcome, string> = {
  PASS: "Pass", PASS_WITH_ACTIONS: "Pass with actions", FAIL: "Fail",
};
export const OUTCOME_TONE: Record<Outcome, string> = { PASS: "ok", PASS_WITH_ACTIONS: "warn", FAIL: "bad" };
export const REASSESS_LABEL: Record<string, string> = {
  never_assessed: "Never assessed", no_expiry: "No expiry set", overdue: "Overdue", due_soon: "Due soon",
  current: "Current",
};
export const REASSESS_TONE: Record<string, string> = {
  never_assessed: "na", no_expiry: "na", overdue: "bad", due_soon: "warn", current: "ok",
};
export const tierLabel = (t: number | null | undefined) => (t ? `Tier ${t}` : "—");
export const VALUE_LABEL: Record<string, string> = { yes: "Yes", partial: "Partial", no: "No", na: "N/A" };
export const valueLabel = (v: string | null) => (v == null ? "—" : VALUE_LABEL[v] ?? v.replace(/_/g, " "));
export const VALUE_TONE: Record<string, string> = { yes: "ok", partial: "warn", no: "bad", na: "na" };

export type Profile = {
  third_party_id: string; name: string; criticality: string | null; status: string;
  computed_tier: Tier; tier_override: Tier | null; override_reason: string | null; tier: Tier;
  reassess_months: number; reassess_months_override: number | null; default_template_id: string | null;
  data_sensitivity: string | null; business_impact: string | null;
  latest_assessment: { id: string; assessed_at: string | null; expires_at: string | null; outcome: Outcome | null } | null;
  reassessment: string;
  open_questionnaire: { id: string; status: QStatus; link_state: LinkState } | null;
};

export type QRow = {
  id: string; third_party_id: string; third_party_name: string; third_party_assessment_id: string;
  template_name: string; status: QStatus; link_state: LinkState; tier: Tier | null;
  total: number; answered: number; expires_at: string | null; submitted_at: string | null;
  respondent_name: string | null; respondent_email: string | null; created_at: string;
  outcome: Outcome | null; score_pct: number | null;
};

export type TemplateRow = {
  id: string; name: string; version_label: string; origin: "MANUAL" | "IMPORT" | "AUDIT_TEMPLATE" | "STARTER";
  status: "DRAFT" | "ACTIVE" | "ARCHIVED"; description: string | null; intro_text: string | null;
  item_count: number; critical_count: number; used_count: number; updated_at: string;
};

export type TemplateItem = {
  id: string; section: string | null; number: string | null; text: string; guidance: string | null;
  response_scale: string[]; fail_values: string[]; weight: number; is_critical: boolean;
  evidence_requested: boolean; control_id: string | null; sort_order: number;
};

export type Answer = {
  id: string; section: string | null; number: string | null; text: string; guidance: string | null;
  response_scale: string[]; fail_values: string[]; weight: number; is_critical: boolean;
  evidence_requested: boolean; value: string | null; comment: string | null; answered_by: string | null;
  answered_at: string | null; review_status: string; reviewer_note: string | null; is_failed: boolean | null;
  answer_library_entry_id: string | null;
};

export type VFile = { id: string; answer_id: string | null; uploaded_by: "VENDOR" | "STAFF";
  evidence_id: string | null; name: string; size: number; mime_type: string; created_at: string };

export type Score = {
  score_pct: number | null; verdict: Outcome | null; suggested_outcome: Outcome | null;
  answered: number; total: number; failed_count: number; failed_critical_count: number;
};

export type QDetail = QRow & {
  token_issued_at: string | null; token_revoked_at: string | null; send_count: number;
  delivery: string | null; first_opened_at: string | null; last_saved_at: string | null;
  submitter_name: string | null; submitter_email: string | null; reviewed_at: string | null;
  failed_item_count: number | null; attestation_text: string | null;
  answers: Answer[]; files: VFile[];
  findings: { answer_id: string; id: string; reference: string | null; title: string; status: string }[];
  tasks: { answer_id: string | null; kind: string; id: string; title: string; status: string; next_due_at: string | null }[];
  assessment: { id: string; outcome: Outcome | null; expires_at: string | null; assessed_at: string | null;
    data_sensitivity: string | null; business_impact: string | null; notes: string | null; evidence_id: string | null };
  vendor: { id: string; name: string; criticality: string | null; security_owner_person_id: string | null;
    security_owner_name: string | null };
  profile: { tier: Tier; computed_tier: Tier; reassess_months: number };
  default_expires_at: string;
  score: Score;
  email_enabled: boolean;
};

export type LinkResult = { link: string; expires_at: string; delivery: "COPY_LINK" | "EMAIL"; email_enabled: boolean };
