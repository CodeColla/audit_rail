/** #37 — automated control tests: the shapes the API returns and the labels every screen
 *  (Control tests, a control's page, Frameworks, the dashboard) shares, so they cannot disagree. */

export type TestResult = "PASS" | "FAIL" | "ERROR" | "SKIP";

export type Param = { name: string; label: string; default: number; minimum: number; maximum: number; unit: string };

export type LinkedControl = { id: string; code: string; statement: string; status: string };

export type ControlTest = {
  id: string; test_key: string; name: string; description: string; source_type: string;
  source_label: string; enabled: boolean; interval_minutes: number;
  owner_person_id: string | null; owner_name: string | null;
  auto_create_finding: boolean; finding_due_days: number; count_error_as_drift: boolean;
  parameters: Record<string, number>; effective_parameters: Record<string, number>;
  last_result: TestResult | null; last_run_at: string | null; last_pass_at: string | null;
  last_fail_at: string | null; last_drift_at: string | null; next_run_at: string | null;
  in_catalog: boolean; created_at: string; updated_at: string;
  controls: LinkedControl[];
  exception: { id: string; reason: string; expires_at: string; created_at: string } | null;
  open_finding: { id: string; reference: string | null; status: string; opened_at: string } | null;
  latest_run: { id: string; result: TestResult; summary: string; started_at: string; is_drift: boolean;
    suppressed: boolean; failing_total: number } | null;
};

export type FailingRef = { kind: string; id: string; label: string; connector_id?: string; [k: string]: unknown };

export type TestRun = {
  id: string; test_id: string; triggered_by: "SCHEDULED" | "MANUAL"; started_at: string;
  finished_at: string | null; result: TestResult; previous_result: TestResult | null; is_drift: boolean;
  summary: string; details: Record<string, any>; failing_refs: FailingRef[];
  source_connector_ids: string[] | null; suppressed_by_exception_id: string | null;
};

export type TestException = {
  id: string; reason: string; expires_at: string; created_at: string; created_by_name: string | null;
  revoked_at: string | null; revoked_by_name: string | null; active: boolean;
};

export type ControlTestDetail = ControlTest & {
  catalog: { parameters: Param[]; default_control_codes: string[]; default_interval_minutes: number } | null;
  exceptions: TestException[];
  findings: { id: string; reference: string | null; title: string; status: string; due_at: string | null;
    opened_at: string; resolved_at: string | null }[];
};

export const RESULT_LABEL: Record<TestResult | "NONE", string> = {
  PASS: "Pass", FAIL: "Fail", ERROR: "Error", SKIP: "Skipped", NONE: "Not run",
};
export const RESULT_TONE: Record<TestResult | "NONE", string> = {
  PASS: "ok", FAIL: "bad", ERROR: "warn", SKIP: "na", NONE: "na",
};
export const resultKey = (r: TestResult | null | undefined): TestResult | "NONE" => r ?? "NONE";

export const SOURCES: { value: string; label: string }[] = [
  { value: "github", label: "GitHub" }, { value: "fleet", label: "Fleet / osquery" },
  { value: "vulnerabilities", label: "Vulnerability register" }, { value: "wazuh", label: "Wazuh" },
  { value: "zabbix", label: "Zabbix" }, { value: "nessus", label: "Nessus" },
  { value: "openvas", label: "OpenVAS / Greenbone" },
];

export const INTERVALS: { value: number; label: string }[] = [
  { value: 60, label: "Every hour" }, { value: 360, label: "Every 6 hours" },
  { value: 720, label: "Every 12 hours" }, { value: 1440, label: "Daily" },
  { value: 10080, label: "Weekly" },
];

export function intervalLabel(minutes: number): string {
  const hit = INTERVALS.find((i) => i.value === minutes);
  if (hit) return hit.label;
  return minutes % 60 === 0 ? `Every ${minutes / 60} hours` : `Every ${minutes} minutes`;
}

/** `2026-12-25T09:14:00Z` → `2026-12-25 09:14` (UTC, as stored). */
export const fmtWhen = (iso: string | null | undefined) => (iso ? iso.slice(0, 16).replace("T", " ") : "—");
export const fmtDate = (iso: string | null | undefined) => (iso ? iso.slice(0, 10) : "—");

/** Where a failing item lives in the app, when it has a page of its own. */
export function refLink(r: FailingRef): string | null {
  if (r.kind === "vulnerability") return `/vulnerabilities/view/${r.id}`;
  if (r.kind === "evidence") return `/evidence/view/${r.id}`;
  if (r.kind === "host" && r.connector_id) return `/admin/integrations/${r.connector_id}`;
  if (r.kind === "connector_object" && r.connector_id) return `/admin/integrations/${r.connector_id}`;
  return null;
}
