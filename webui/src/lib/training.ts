// #31 — shared by the Training page, the person drawer and the dashboard.

export type AssignmentStatus = "ASSIGNED" | "OVERDUE" | "COMPLETED" | "WAIVED";

export type Counts = {
  assigned: number; overdue: number; completed: number; waived: number; open: number;
  /** People up to date for the current cycle / people who owe it (next cycles don't count). */
  people_done: number; people_owed: number;
};

export type Training = {
  id: string; title: string; description: string | null; cadence_months: number | null;
  owner_person_id: string | null; owner_name: string | null; status: "ACTIVE" | "RETIRED";
  content_url: string | null; content_file_id: string | null; has_pdf: boolean;
  content_file_name?: string | null; counts: Counts; created_at: string;
};

export type Assignment = {
  id: string; training_id: string; person_id: string; due_at: string | null;
  completed_at: string | null; status: AssignmentStatus; evidence_id: string | null;
  completion_note: string | null; waive_note: string | null;
  title: string; description: string | null; cadence_months: number | null;
  content_url: string | null; has_pdf: boolean; training_status: "ACTIVE" | "RETIRED";
  full_name: string; department: string | null; manager_id: string | null;
  evidence_title: string | null; evidence_has_file: boolean | null;
  relation: "editor" | "self" | "manager" | null;
  can_complete: boolean; can_waive: boolean; next_due_at: string | null;
};

export type Me = { person: { id: string; full_name: string } | null; mine: Assignment[]; team: Assignment[] };

export const STATUS_TONE: Record<AssignmentStatus, string> = {
  OVERDUE: "overdue", ASSIGNED: "info", COMPLETED: "ok", WAIVED: "na",
};

export const STATUS_LABEL: Record<AssignmentStatus, string> = {
  OVERDUE: "Overdue", ASSIGNED: "Assigned", COMPLETED: "Completed", WAIVED: "Waived",
};

export function repeatsLabel(months: number | null): string {
  if (!months) return "None";
  if (months === 12) return "Annual";
  if (months === 1) return "Monthly";
  if (months === 3) return "Quarterly";
  return `Every ${months} months`;
}

export function contentLabel(t: { content_url: string | null; has_pdf: boolean }): string {
  if (t.content_url && t.has_pdf) return "Link + PDF";
  if (t.content_url) return "Link";
  if (t.has_pdf) return "PDF";
  return "—";
}

export const todayIso = () => {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
};
