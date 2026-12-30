import { useQueryClient } from "@tanstack/react-query";

/**
 * The annual compliance calendar's (1.4.0 #67) types and vocabulary, shared by the Cyber
 * calendar's occurrence drawer and the "Compliance activities" panel (admin/AnnualCalendar.tsx).
 */

export type EffStatus = "PLANNED" | "IN_PROGRESS" | "DONE" | "SKIPPED" | "OVERDUE";
export type Occurrence = {
  id: string; kind: "activity" | "task_run"; activity_id: string | null; title: string;
  activity_type: string | null; department: string | null;
  owner_person_id: string | null; owner_name: string | null;
  due_date: string; rescheduled_from: string | null;
  status: string; effective_status: EffStatus;
  frequency: string | null; interval_count: number | null; recurrence: string;
  notes: string | null; completed_at: string | null;
  evidence_id: string | null; evidence_title: string | null;
  task_id: string | null; task_title: string | null;
  task_run_id: string | null; task_run_status: string | null;
  control_id: string | null; activity_status: string | null; read_only: boolean;
};
export type Activity = {
  id: string; title: string; description: string | null; activity_type: string;
  department: string | null; owner_person_id: string | null; owner_name: string | null;
  start_date: string; end_date: string | null;
  frequency: string | null; interval_count: number | null; recurrence: string;
  task_id: string | null; task_title: string | null;
  control_id: string | null; control_code: string | null; control_statement: string | null;
  status: "ACTIVE" | "ARCHIVED";
  counts?: Record<EffStatus, number>;
};
export type TaskLite = { id: string; title: string };
export type Ev = { id: string; title: string };

export const STATUS_LABEL: Record<EffStatus, string> = {
  PLANNED: "Planned", IN_PROGRESS: "In progress", DONE: "Done", SKIPPED: "Skipped", OVERDUE: "Overdue",
};
/** The PLAN §6.2 colours: overdue = bad, done = ok, planned = na, in progress = info. */
export const STATUS_TONE: Record<EffStatus, string> = {
  PLANNED: "na", IN_PROGRESS: "info", DONE: "ok", SKIPPED: "na", OVERDUE: "bad",
};
export const SETTABLE: { v: string; label: string; tone: string }[] = [
  { v: "PLANNED", label: "Planned", tone: "na" },
  { v: "IN_PROGRESS", label: "In progress", tone: "info" },
  { v: "DONE", label: "Done", tone: "ok" },
  { v: "SKIPPED", label: "Skipped", tone: "na" },
];

/** UI presets over the API's frequency × interval. Half-yearly is MONTHLY × 6 (PLAN §5.2). */
export const PRESETS = [
  { key: "once", label: "One-off", frequency: "", interval: 1 },
  { key: "monthly", label: "Monthly", frequency: "MONTHLY", interval: 1 },
  { key: "quarterly", label: "Quarterly", frequency: "QUARTERLY", interval: 1 },
  { key: "half", label: "Half-yearly", frequency: "MONTHLY", interval: 6 },
  { key: "yearly", label: "Yearly", frequency: "YEARLY", interval: 1 },
  { key: "custom", label: "Custom", frequency: "", interval: 1 },
] as const;
export const FREQUENCIES = ["DAILY", "WEEKLY", "MONTHLY", "QUARTERLY", "YEARLY"] as const;
export const UNIT: Record<string, string> = {
  DAILY: "day(s)", WEEKLY: "week(s)", MONTHLY: "month(s)", QUARTERLY: "quarter(s)", YEARLY: "year(s)",
};

export function presetOf(frequency: string | null, interval: number | null): string {
  if (!frequency) return "once";
  const hit = PRESETS.find((p) => p.key !== "custom" && p.frequency === frequency && p.interval === interval);
  return hit ? hit.key : "custom";
}

/** Both views of the same data: the annual queries and the Cyber calendar feed. */
export function invalidateCalendar(qc: ReturnType<typeof useQueryClient>) {
  qc.invalidateQueries({ queryKey: ["compliance-calendar"] });
  qc.invalidateQueries({ queryKey: ["cyber-calendar"] });
}
