// #32 — types and labels shared by the access review list and the campaign workspace.

export type CampaignStatus = "DRAFT" | "IN_PROGRESS" | "PENDING_ACTIONS" | "COMPLETED" | "CANCELLED";
export type Decision = "PENDING" | "APPROVED" | "REVOKE" | "DEFER" | "ESCALATE";

export type Counts = {
  total: number; pending: number; approved: number; revoke: number; defer: number;
  escalate: number; revoke_open: number; flagged: number; unmatched: number;
};

export type Campaign = {
  id: string; name: string; description: string | null; status: CampaignStatus;
  due_at: string | null; started_at: string | null; completed_at: string | null;
  owner_person_id: string | null; owner_name: string | null; document_id: string | null;
  created_at: string; counts: Counts;
};

export type Source = {
  id: string; name: string; imported_at: string | null; file_name: string | null;
  sha256: string | null; size_bytes: number | null; entry_count: number;
};

export type Flag = { code: string; label: string; reason: string | null };

export type Entry = {
  id: string; source_id: string; source_name: string; person_id: string | null;
  person_name: string | null; email: string | null; account_name: string | null;
  roles: string[]; is_admin: boolean; mfa_status: string | null; account_type: string;
  last_login: string | null; flag_count: number; flags: Flag[]; decision: Decision;
  decision_note: string | null; decided_by_name: string | null; decided_at: string | null;
  revocation_actioned_at: string | null; revocation_note: string | null;
  actioned_by_name: string | null;
};

export type HistoryRow = {
  id: string; decision: Decision; note: string | null; decided_at: string;
  decided_by_name: string | null;
};

export const STATUS_LABEL: Record<CampaignStatus, string> = {
  DRAFT: "Draft", IN_PROGRESS: "In progress", PENDING_ACTIONS: "Pending actions",
  COMPLETED: "Completed", CANCELLED: "Cancelled",
};
/** Pill tones (lib/ui PILL keys) per campaign status. */
export const STATUS_TONE: Record<CampaignStatus, string> = {
  DRAFT: "draft", IN_PROGRESS: "info", PENDING_ACTIONS: "warn", COMPLETED: "ok", CANCELLED: "na",
};

export const DECISION_LABEL: Record<Decision, string> = {
  PENDING: "Pending", APPROVED: "Approved", REVOKE: "Revoke", DEFER: "Deferred", ESCALATE: "Escalated",
};
export const DECISION_TONE: Record<Decision, string> = {
  PENDING: "pending", APPROVED: "ok", REVOKE: "bad", DEFER: "warn", ESCALATE: "info",
};

/** The auto-flags, as documented in api/domain/access_reviews.py. */
export const FLAG_HELP: { code: string; label: string; help: string }[] = [
  { code: "ORPHANED", label: "Orphaned", help: "No person in People has this email." },
  { code: "ADMIN_NO_MFA", label: "Admin without MFA", help: "An admin account with MFA disabled." },
  { code: "NO_MFA", label: "No MFA", help: "MFA is disabled on a non-admin account." },
  { code: "DORMANT_90D", label: "Dormant 90+ days", help: "Last login more than 90 days before the import." },
  { code: "INACTIVE_PERSON", label: "Inactive person", help: "The matched person is inactive or past their contract end." },
];

export function pct(c: Counts): number {
  return c.total ? Math.round(((c.total - c.pending) / c.total) * 100) : 0;
}

export function accountLabel(e: { email: string | null; account_name: string | null }): string {
  return e.email ?? e.account_name ?? "";
}
