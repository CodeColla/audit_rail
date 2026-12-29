/**
 * Where a notification's row should take you: `notifications.entity_type` → an in-app route.
 *
 * One map for the whole app so each issue that starts writing a new kind of notification adds
 * one line here instead of teaching the bell about itself. An entity type with no entry still
 * renders in the bell; clicking it only marks it read.
 */
export type NotificationRow = {
  id: string;
  type: string;
  title: string;
  body: string | null;
  entity_type: string | null;
  entity_id: string | null;
  read_at: string | null;
  created_at: string;
};

const ROUTES: Record<string, (id: string) => string> = {
  // #68
  certificate: (id) => `/certificates/view/${id}`,
  // #69: a digest bell ("5 vulnerabilities breached their SLA") has no single id.
  vulnerability: (id) => (id ? `/vulnerabilities/view/${id}` : "/vulnerabilities"),
  vuln_scan: (id) => (id ? `/vulnerabilities/scans/${id}` : "/vulnerabilities"),
  finding: (id) => (id ? `/findings/view/${id}` : "/findings"),
  // #37: drift and failing-test bells
  control_test: (id) => (id ? `/control-tests/${id}` : "/control-tests"),
  // Tasks have no per-task route; the list is where an overdue run is completed.
  task: () => "/tasks",
  risk: (id) => `/risks/view/${id}`,
  asset: (id) => `/assets/view/${id}`,
  incident: (id) => `/incidents/view/${id}`,
  third_party: (id) => `/third-parties/view/${id}`,
  evidence: (id) => `/evidence/view/${id}`,
  document: (id) => `/documents/${id}`,
  control: (id) => `/controls/view/${id}`,
  assessment: (id) => `/audits/${id}`,
  access_review: (id) => `/access-reviews/${id}`,
  training: () => "/training",
  // [1.5.0 #34]
  rights_request: (id) => `/data/requests/view/${id}`,
  dpia: (id) => `/data/dpias/${id}`,
  processing_activity: (id) => `/data/processing/view/${id}`,
  // [1.5.0 #35]
  vendor_questionnaire: (id) => `/third-parties/questionnaires/${id}`,
  // [1.6.0 #85]
  application: (id) => `/access-register/apps/${id}`,
  // [1.6.0 #86]
  scope_profile: () => "/scope",
  soa_proposal: (id) => `/scope/proposals/${id}`,
  // [1.6.0 #91]
  calendar_event: (id) => `/tasks?tab=calendar${id ? `&event=${id}` : ""}`,
  calendar_occurrence: (id) => `/tasks?tab=calendar${id ? `&occurrence=${id}` : ""}`,
};

export function notificationLink(n: Pick<NotificationRow, "entity_type" | "entity_id">): string | null {
  if (!n.entity_type) return null;
  const route = ROUTES[n.entity_type];
  if (!route) return null;
  return route(n.entity_id ?? "");
}
