/**
 * Pages a 1.6.0 branch deliberately adds to a role's reachable set, on top of
 * nav-baseline-1.4.0.json (spec 81). Keyed by spec 81's role names. Each branch fills only its own
 * slot. The release commit folds these into nav-baseline-1.6.0.json and deletes this file.
 */
export const ADDITIONS: Record<string, string[]> = {
  /* [1.6.0 #85] */
  /* [1.6.0 #86] */
  "Super Admin": ["/scope"], "Admin": ["/scope"], "Editor": ["/scope"], "Viewer": ["/scope"],
  "only: soa.view": ["/scope"],
};
