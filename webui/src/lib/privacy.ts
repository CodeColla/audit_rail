/** Shapes and display vocabulary for #34: RoPA, DPIAs and data-subject rights requests. Deadlines
 *  (`effective_due`, `days_left`, `overdue`) always come from the API, never computed here, so the
 *  queue, the reminders job and the SLA report cannot disagree. */

export type Regime = "GDPR" | "DPDP" | "BOTH";
export const REGIMES: Regime[] = ["GDPR", "DPDP", "BOTH"];
export const REGIME_LABEL: Record<Regime, string> = { GDPR: "GDPR", DPDP: "DPDP", BOTH: "GDPR + DPDP" };

// The DPDP Act names the same roles differently; show the one the record's law uses.
export function roleLabel(role: string, regime: Regime): string {
  const dpdp = regime === "DPDP";
  if (role === "CONTROLLER") return dpdp ? "Data Fiduciary" : regime === "BOTH" ? "Controller / Data Fiduciary" : "Controller";
  if (role === "PROCESSOR") return dpdp ? "Data Processor" : "Processor";
  if (role === "JOINT_CONTROLLER") return dpdp ? "Joint Data Fiduciary" : "Joint controller";
  return role;
}
export const OUR_ROLES = ["CONTROLLER", "PROCESSOR", "JOINT_CONTROLLER"];
export const TP_ROLES = ["PROCESSOR", "SUB_PROCESSOR", "JOINT_CONTROLLER", "RECIPIENT"];
export const TP_ROLE_LABEL: Record<string, string> = {
  PROCESSOR: "Processor", SUB_PROCESSOR: "Sub-processor", JOINT_CONTROLLER: "Joint controller", RECIPIENT: "Recipient",
};
export const PA_STATUSES = ["DRAFT", "ACTIVE", "RETIRED"];

export type Activity = {
  id: string; reference: string; name: string; purpose: string; description: string | null;
  regime: Regime; our_role: string; legal_basis: string | null;
  data_subject_categories: string[]; personal_data_categories: string[];
  special_category_data: boolean; children_data: boolean;
  sources: string | null; recipients_note: string | null;
  cross_border_transfer: boolean; transfer_countries: string[]; transfer_mechanism: string | null;
  retention_period: string | null; security_measures: string | null;
  owner_person_id: string | null; owner_name: string | null;
  status: string; dpia_required: string; last_reviewed_at: string | null; next_review_at: string | null;
  data_item_count: number; third_party_count: number; dpia_count: number; open_request_count: number;
};
export type ActivityDetail = Activity & {
  data_items: { id: string; name: string; classification: string }[];
  third_parties: { id: string; name: string; role: string }[];
  dpias: { id: string; reference: string; version: number; kind: string; title: string; status: string }[];
  rights_requests: { id: string; reference: string; request_type: string; status: string;
    effective_due: string; days_left: number | null; overdue: boolean }[];
};

export type DpiaStatus = "DRAFT" | "IN_REVIEW" | "APPROVED" | "REJECTED" | "SUPERSEDED";
export const DPIA_STATUSES: DpiaStatus[] = ["DRAFT", "IN_REVIEW", "APPROVED", "REJECTED", "SUPERSEDED"];
export const DPIA_STATUS_LABEL: Record<DpiaStatus, string> = {
  DRAFT: "Draft", IN_REVIEW: "In review", APPROVED: "Approved", REJECTED: "Rejected", SUPERSEDED: "Superseded",
};
export const DPIA_STATUS_TONE: Record<DpiaStatus, string> = {
  DRAFT: "draft", IN_REVIEW: "in_review", APPROVED: "approved", REJECTED: "bad", SUPERSEDED: "na",
};
export const SCREENING_LABEL: Record<string, string> = {
  REQUIRED: "Required", NOT_REQUIRED: "Not required", UNDETERMINED: "Undetermined",
};
export const RISK_LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

export type Dpia = {
  id: string; reference: string; version: number; kind: "DPIA" | "TIA"; title: string;
  processing_activity_id: string | null; activity_reference: string | null; activity_name: string | null;
  project_description: string | null; regime: Regime; status: DpiaStatus; screening_result: string;
  risk_description: string | null; inherent_risk: string | null; measures: string | null; residual_risk: string | null;
  dpo_consulted: boolean; dpo_advice: string | null; prior_consultation_required: boolean;
  owner_person_id: string | null; owner_name: string | null;
  reviewer_person_id: string | null; reviewer_name: string | null;
  supersedes_id: string | null; amendment_reason: string | null;
  submitted_at: string | null; decided_at: string | null; decision_note: string | null;
  signed_off_by_person_id: string | null; content_sha256: string | null; next_review_at: string | null;
  is_head: boolean; created_at: string; updated_at: string;
};
export type DpiaAnswer = {
  question_key: string; section: string; question_text: string; group: string;
  answer_choice: string | null; answer_text: string | null;
};
export type DpiaDetail = Dpia & {
  answers: DpiaAnswer[];
  screening_suggestion: { result: string; edpb_criteria_met: number; dpdp_indicators_met: number };
  section_labels: Record<string, string>;
  signed_off_by_name: string | null; decided_by_name: string | null;
  evidence: { id: string; title: string; evidence_type: string; valid_until: string | null }[];
  risks: { id: string; reference: string | null; title: string; status: string }[];
  findings: { id: string; reference: string | null; title: string; status: string; due_at: string | null }[];
  versions: { id: string; version: number; status: DpiaStatus; decided_at: string | null; amendment_reason: string | null }[];
  frozen: boolean;
};

export type RrStatus = "OPEN" | "IN_PROGRESS" | "EXTENDED" | "COMPLETED" | "REJECTED";
export const RR_STATUS_LABEL: Record<RrStatus, string> = {
  OPEN: "Open", IN_PROGRESS: "In progress", EXTENDED: "Extended", COMPLETED: "Completed", REJECTED: "Rejected",
};
export const OPEN_STATUSES: RrStatus[] = ["OPEN", "IN_PROGRESS", "EXTENDED"];
export const OUTCOMES = ["FULFILLED", "PARTIALLY_FULFILLED", "REFUSED", "WITHDRAWN"];
export const OUTCOME_LABEL: Record<string, string> = {
  FULFILLED: "Fulfilled", PARTIALLY_FULFILLED: "Partially fulfilled", REFUSED: "Refused", WITHDRAWN: "Withdrawn",
};

export type RightsRequest = {
  id: string; reference: string; regime: Regime; request_type: string; channel: string | null;
  requester_name: string; requester_email: string | null; requester_phone: string | null;
  requester_reference: string | null; on_behalf_of: string | null;
  identity_verified_at: string | null; identity_verification_note: string | null;
  processing_activity_id: string | null; activity_reference?: string | null; activity_name?: string | null;
  received_at: string; due_at: string; extended_due_at: string | null; extension_reason: string | null;
  assignee_person_id: string | null; assignee_name: string | null;
  status: RrStatus; outcome: string | null; outcome_notes: string | null; rejection_reason: string | null;
  completed_at: string | null;
  effective_due: string; days_left: number | null; overdue: boolean; closed_on_time: boolean | null;
};
export type RightsRequestDetail = RightsRequest & {
  latest_extension: string | null; policy: Policy;
  timeline: { id: string; kind: string; body: string | null; from_status: string | null; to_status: string | null;
    created_at: string; actor_name: string | null }[];
  evidence: { id: string; title: string; evidence_type: string; valid_until: string | null }[];
};

export type Policy = { due_days: number; max_extension_days: number; reminder_days_before: number; updated_at?: string };
export type Policies = { GDPR: Policy; DPDP: Policy; BOTH: Policy; defaults: Record<"GDPR" | "DPDP", Policy> };

export type PrivacySummary = {
  activities: Record<string, number>; dpias: Record<DpiaStatus, number>;
  requests: Record<Regime, { open: number; overdue: number; due_7d: number }>;
  requests_total: { open: number; overdue: number; due_7d: number };
};

export const fmtDate = (v: string | null | undefined) => (v ? v.slice(0, 10) : "—");

export function dueText(r: { days_left: number | null; overdue: boolean; status: string; closed_on_time: boolean | null }): string {
  if (r.days_left == null) return r.closed_on_time == null ? "closed" : r.closed_on_time ? "closed on time" : "closed late";
  if (r.overdue) return `${-r.days_left} day${r.days_left === -1 ? "" : "s"} overdue`;
  if (r.days_left === 0) return "due today";
  return `${r.days_left} day${r.days_left === 1 ? "" : "s"} left`;
}
export function dueTone(r: { days_left: number | null; overdue: boolean; closed_on_time: boolean | null }): string {
  if (r.days_left == null) return r.closed_on_time === false ? "warn" : "ok";
  if (r.overdue) return "overdue";
  return r.days_left <= 7 ? "due_soon" : "open";
}
