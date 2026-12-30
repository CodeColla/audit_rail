import { test, expect, APIRequestContext, Page } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ADDITIONS } from "./fixtures/nav-additions-1.6.0.ts";

/**
 * #80 — RBAC nav equivalence. The sidebar regrouping folded Answer library into an Audits tab and
 * Roles / API tokens / Trust page / Admin into Settings tabs. No permission changed, so every role
 * must still reach exactly the pages it reached in 1.4.0.
 *
 * "Reachable" = every in-app href in the sidebar (collapsed groups expanded first), plus every tab
 * of a section tab bar (`[data-section-tabs]`) on a page reached that way, followed transitively.
 * The 1.4.0 sets are in fixtures/nav-baseline-1.4.0.json. They were recorded by running THIS crawl
 * against the 1.4.0 Shell (origin/staging before #80) with NAV_BASELINE_OUT set, which writes the
 * observed sets instead of comparing them. The 1.4.0 Shell has no collapsible groups and no section
 * tab bars, so the same crawl reads only its flat sidebar and footer there.
 *
 * Roles: Super Admin, the three built-in roles, one custom role per 1.4.0 module holding only
 * `<module>.view`, a few combined custom roles, and a login linked to a person with no training
 * permission (the "My training" exception). Logins come from the e2e make-member hook, which links
 * no person, except the My-training one, which is invited through People so it is linked.
 */

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE = path.join(HERE, "fixtures", "nav-baseline-1.4.0.json");
const RECORD_TO = process.env.NAV_BASELINE_OUT;

const PASSWORD = "Passw0rdOne";
const TEMP = "Temp1234x";
const stamp = Date.now();
const auth = (t: string) => ({ Authorization: `Bearer ${t}` });

// Frozen: the 27 permission modules of 1.4.0. A module added later (e.g. #34's `privacy`) is not
// part of the equivalence proof, because it had no entry point to preserve.
const MODULES_1_4_0 = [
  "dashboard", "people", "access_reviews", "users", "roles", "org", "audits", "answer_library",
  "controls", "soa", "evidence", "documents", "risks", "assets", "data", "certificates",
  "third_parties", "incidents", "obligations", "tasks", "training", "reports", "trust_center",
  "connectors", "servers", "vulnerabilities", "control_tests",
];

const COMBINED: Record<string, string[]> = {
  "combo: roles + trust_center": ["roles.view", "trust_center.view"],
  "combo: users + connectors": ["users.view", "connectors.view"],
  "combo: answer_library + data": ["answer_library.view", "data.view"],
  "combo: org + audits + reports": ["org.view", "audits.view", "reports.view"],
};
const MY_TRAINING = "my training: dashboard only, linked to a person";

// The order of the Settings tabs; /settings must land on the first one the role can reach.
const SETTINGS_ORDER = ["/admin", "/roles", "/admin/api-tokens", "/admin/trust"];

type Login = { email: string };
const logins: Record<string, Login> = {};
const recorded: Record<string, string[]> = {};
let ownerEmail = "", ownerToken = "";

async function apiLogin(request: APIRequestContext, email: string, password: string) {
  const r = await request.post("/api/auth/login", { data: { email, password } });
  expect(r.status(), await r.text()).toBe(200);
  return (await r.json()).access_token as string;
}

async function makeMember(request: APIRequestContext, roleName: string, tag: string) {
  const email = `nav-${tag}-${stamp}@example.com`;
  const r = await request.post("/api/e2e/make-member", { headers: auth(ownerToken),
    data: { email, full_name: `Nav ${tag}`, role_name: roleName, password: PASSWORD } });
  expect(r.status(), await r.text()).toBe(201);
  return { email };
}

async function customRole(request: APIRequestContext, name: string, permissions: string[]) {
  const r = await request.post("/api/roles", { headers: auth(ownerToken), data: { name, permissions } });
  expect(r.status(), await r.text()).toBe(201);
  return (await r.json()).id as string;
}

async function uiLogin(page: Page, email: string) {
  await page.goto("/login");
  await page.evaluate(() => localStorage.clear());
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });
  await expect(page.locator("aside")).toBeVisible();
  // The Training entry for "My training" waits on /training/me; let the first queries settle.
  await page.waitForLoadState("networkidle", { timeout: 10_000 }).catch(() => {});
}

const pathOf = (href: string) => new URL(href, "http://x").pathname;

async function sidebarHrefs(page: Page): Promise<string[]> {
  const aside = page.locator("aside");
  // Expand every collapsed group (none exist in the 1.4.0 Shell).
  const closed = aside.locator('nav button[aria-expanded="false"]');
  while (await closed.count()) await closed.first().click();
  const hrefs = await aside.locator("a[href]").evaluateAll((as) => as.map((a) => a.getAttribute("href") ?? ""));
  return hrefs.filter((h) => h.startsWith("/")).map(pathOf);
}

async function tabHrefs(page: Page, url: string): Promise<string[]> {
  await page.goto(url);
  // A section tab bar renders with its page's heading. A page with no heading has no tab bar.
  await page.locator("h1").first().waitFor({ timeout: 8_000 }).catch(() => {});
  const hrefs = await page.locator("[data-section-tabs] a[href]")
    .evaluateAll((as) => as.map((a) => a.getAttribute("href") ?? ""));
  return hrefs.filter((h) => h.startsWith("/")).map(pathOf);
}

async function reachable(page: Page): Promise<string[]> {
  await page.goto("/");
  await page.waitForLoadState("networkidle", { timeout: 10_000 }).catch(() => {});
  const seen = new Set(await sidebarHrefs(page));
  const queue = [...seen];
  while (queue.length) {
    const url = queue.shift()!;
    for (const t of await tabHrefs(page, url)) {
      if (!seen.has(t)) { seen.add(t); queue.push(t); }
    }
  }
  return [...seen].sort();
}

function baseline(): Record<string, string[]> {
  return JSON.parse(fs.readFileSync(FIXTURE, "utf8")).roles;
}

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => {
  test.setTimeout(180_000);
  ownerEmail = `nav-owner-${stamp}@example.com`;
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Nav Owner", email: ownerEmail, password: PASSWORD,
    organisation_name: `Nav Matrix Org ${stamp}`, gst_number: null } });
  expect(s.status(), await s.text()).toBe(201);
  ownerToken = (await s.json()).access_token;
  logins["Super Admin"] = { email: ownerEmail };

  for (const r of ["Admin", "Editor", "Viewer"]) logins[r] = await makeMember(request, r, r.toLowerCase());
  for (const m of MODULES_1_4_0) {
    await customRole(request, `Only ${m}`, [`${m}.view`]);
    logins[`only: ${m}.view`] = await makeMember(request, `Only ${m}`, `only-${m.replace(/_/g, "-")}`);
  }
  let i = 0;
  for (const [name, perms] of Object.entries(COMBINED)) {
    await customRole(request, `Combo ${++i}`, perms);
    logins[name] = await makeMember(request, `Combo ${i}`, `combo-${i}`);
  }

  // Invited through People, so the login is linked to a person and gets My training.
  const rid = await customRole(request, "Dashboard only", ["dashboard.view"]);
  const p = await request.post("/api/people", { headers: auth(ownerToken),
    data: { full_name: "Nav Trainee", email: `nav-trainee-${stamp}@example.com` } });
  expect(p.status(), await p.text()).toBe(201);
  const inv = await request.post(`/api/people/${(await p.json()).id}/invite`, { headers: auth(ownerToken),
    data: { role_id: rid, password: TEMP } });
  expect(inv.status(), await inv.text()).toBe(201);
  const email = `nav-trainee-${stamp}@example.com`;
  const t = await apiLogin(request, email, TEMP);
  const c = await request.post("/api/auth/change-password", { headers: auth(t),
    data: { current_password: TEMP, new_password: PASSWORD } });
  expect(c.status(), await c.text()).toBe(200);
  logins[MY_TRAINING] = { email };
});

test.afterAll(() => {
  if (!RECORD_TO) return;
  const roles = Object.fromEntries(Object.keys(recorded).sort().map((k) => [k, recorded[k]]));
  fs.writeFileSync(RECORD_TO, JSON.stringify({
    description: "Pages reachable from the sidebar per role in AuditRail 1.4.0 (before #80). "
      + "Recorded by webui/e2e/81-nav-rbac-matrix.standalone.spec.ts with NAV_BASELINE_OUT set, "
      + "run against the 1.4.0 Shell.",
    roles,
  }, null, 2) + "\n");
});

const ROLE_NAMES = ["Super Admin", "Admin", "Editor", "Viewer",
  ...MODULES_1_4_0.map((m) => `only: ${m}.view`), ...Object.keys(COMBINED), MY_TRAINING];

for (const role of ROLE_NAMES) {
  test(`reachable pages: ${role}`, async ({ page }) => {
    test.setTimeout(120_000);
    const errors: string[] = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await uiLogin(page, logins[role].email);
    const got = await reachable(page);
    if (RECORD_TO) { recorded[role] = got; return; }

    const base = baseline()[role];
    expect(base, `no baseline for ${role}`).toBeDefined();
    // A 1.6.0 branch may add pages (fixtures/nav-additions-1.6.0.ts) but must never take one away.
    expect(base.filter((p) => !got.includes(p)), `baseline pages lost for ${role}`).toEqual([]);
    const want = [...new Set([...base, ...(ADDITIONS[role] ?? [])])].sort();
    expect(got, `reachable pages for ${role}`).toEqual(want);

    // /settings is the one new URL: the first Settings tab the role holds, else Not allowed.
    const first = SETTINGS_ORDER.find((p) => want.includes(p));
    await page.goto("/settings");
    if (first) {
      await expect(page).toHaveURL(new RegExp(`${first.replace(/\//g, "\\/")}$`));
    } else {
      await expect(page.getByTestId("not-allowed")).toBeVisible();
      await expect(page).toHaveURL(/\/settings$/);
    }
    expect(errors, `page errors for ${role}`).toEqual([]);
  });
}

test("the baseline covers every role and the folded entry points", async () => {
  test.skip(!!RECORD_TO, "recording");
  const b = baseline();
  expect(Object.keys(b).sort()).toEqual([...ROLE_NAMES].sort());
  // A misspelt role key in the additions fixture would otherwise be silently ignored.
  expect(Object.keys(ADDITIONS).filter((r) => !ROLE_NAMES.includes(r))).toEqual([]);
  // The cases #80 could silently have broken, pinned explicitly.
  expect(b["only: answer_library.view"]).toEqual(["/answer-library"]);
  expect(b["only: trust_center.view"]).toEqual(["/admin/trust"]);
  expect(b["only: org.view"]).toEqual(["/admin/api-tokens"]);
  expect(b["combo: roles + trust_center"]).toEqual(["/admin/trust", "/roles"]);
  expect(b[MY_TRAINING]).toEqual(["/", "/training"]);
});

test("every pre-#80 URL still loads in place for the Super Admin", async ({ page }) => {
  test.skip(!!RECORD_TO, "recording");
  test.setTimeout(120_000);
  await uiLogin(page, ownerEmail);
  const fake = "00000000-0000-4000-8000-000000000000";
  const urls = [
    "/roles", "/admin", "/admin/api-tokens", "/admin/trust", "/admin/integrations", "/answer-library",
    "/audits", "/audits/import", "/mappings", "/controls", "/frameworks", "/control-tests", "/evidence",
    "/findings", "/documents", "/risks", "/third-parties", "/data", "/incidents", "/tasks", "/assets",
    "/servers", "/vulnerabilities", "/certificates", "/people", "/training", "/access-reviews", "/reports",
    `/risks/view/${fake}`, `/assets/view/${fake}`, `/third-parties/view/${fake}`, `/incidents/view/${fake}`,
    `/certificates/view/${fake}`, `/servers/view/${fake}`, `/vulnerabilities/view/${fake}`,
    `/findings/view/${fake}`, `/people/view/${fake}`, `/controls/view/${fake}`, `/evidence/view/${fake}`,
  ];
  for (const url of urls) {
    await page.goto(url);
    await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
    await page.waitForTimeout(150);
    expect(new URL(page.url()).pathname, `${url} must not bounce home`).toBe(url);
  }
});
