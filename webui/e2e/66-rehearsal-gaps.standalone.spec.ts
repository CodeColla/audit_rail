import { test, expect, APIRequestContext, Page } from "@playwright/test";

/**
 * #45 — gaps found rehearsing 1.1.0 with every login type, in a real browser.
 *
 * Self-contained: signs up its own organisation, then gives it an Editor and a Viewer.
 *   - the sidebar shows the real role, not the legacy "member"
 *   - the dashboard subtitle names the organisation
 *   - a Viewer is not offered "Complete" on the Tasks list (the API already refused it)
 *   - /roles, /admin and /admin/api-tokens by URL say "Not allowed" instead of a skeleton
 *   - a login with a temporary password reaches only the change-password screen, and the API
 *     refuses everything else for it
 */

const PASSWORD = "Passw0rdOne";
const TEMP = "Temp1234x";
const stamp = Date.now();
const ORG = `Fix Org ${stamp}`;

let ownerToken = "";
let roleIds: Record<string, string> = {};

const auth = (t: string) => ({ Authorization: `Bearer ${t}` });

async function apiLogin(request: APIRequestContext, email: string, password: string) {
  const r = await request.post("/api/auth/login", { data: { email, password } });
  expect(r.status(), await r.text()).toBe(200);
  return (await r.json()).access_token as string;
}

/** Invite a person as `role` with a temporary password; optionally replace it with PASSWORD. */
async function makeUser(request: APIRequestContext, role: string, tag: string, keepTemp = false) {
  const email = `${tag}-${stamp}@example.com`;
  const p = await request.post("/api/people", { headers: auth(ownerToken),
    data: { full_name: `${role} Person`, email } });
  expect(p.status(), await p.text()).toBe(201);
  const inv = await request.post(`/api/people/${(await p.json()).id}/invite`, { headers: auth(ownerToken),
    data: { role_id: roleIds[role], password: TEMP } });
  expect(inv.status(), await inv.text()).toBe(201);
  if (!keepTemp) {
    const t = await apiLogin(request, email, TEMP);
    const c = await request.post("/api/auth/change-password", { headers: auth(t),
      data: { current_password: TEMP, new_password: PASSWORD } });
    expect(c.status(), await c.text()).toBe(200);
  }
  return email;
}

async function uiLogin(page: Page, email: string, password: string) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

test.describe.configure({ mode: "serial" });

let ownerEmail = "", editorEmail = "", viewerEmail = "", tempEmail = "";

test.beforeAll(async ({ request }) => {
  ownerEmail = `owner-${stamp}@example.com`;
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Fix Owner", email: ownerEmail, password: PASSWORD, organisation_name: ORG, gst_number: null } });
  expect(s.status(), await s.text()).toBe(201);
  ownerToken = (await s.json()).access_token;
  const roles = await request.get("/api/roles", { headers: auth(ownerToken) });
  roleIds = Object.fromEntries((await roles.json()).map((r: any) => [r.name, r.id]));
  const t = await request.post("/api/tasks", { headers: auth(ownerToken), data: {
    title: `Quarterly review ${stamp}`, frequency: "MONTHLY", interval_count: 1, next_due_at: "2030-01-15" } });
  expect(t.status(), await t.text()).toBe(201);
  editorEmail = await makeUser(request, "Editor", "editor");
  viewerEmail = await makeUser(request, "Viewer", "viewer");
  tempEmail = await makeUser(request, "Editor", "temp", true);
});

test("Super Admin: real role label, org name in the dashboard subtitle, can open Roles and Admin", async ({ page }) => {
  await uiLogin(page, ownerEmail, PASSWORD);
  await page.getByRole("button", { name: "Account" }).click();
  await expect(page.getByTestId("role-label")).toHaveText("Super Admin");
  await page.keyboard.press("Escape");
  await page.goto("/");
  await expect(page.getByText(`Where ${ORG} stands`)).toBeVisible();
  await expect(page.getByText("Where KIAM stands")).toHaveCount(0);
  await page.goto("/roles");
  await expect(page.getByRole("heading", { name: "Roles" })).toBeVisible();
  await page.goto("/admin");
  await expect(page.getByRole("heading", { name: "Masters" })).toBeVisible();
  await expect(page.getByTestId("not-allowed")).toHaveCount(0);
});

test("Editor: sees Complete on Tasks, role label says Editor, no access to Roles/Admin/API tokens", async ({ page }) => {
  await uiLogin(page, editorEmail, PASSWORD);
  await page.getByRole("button", { name: "Account" }).click();
  await expect(page.getByTestId("role-label")).toHaveText("Editor");
  await page.keyboard.press("Escape");
  await page.goto("/tasks");
  await expect(page.getByText(`Quarterly review ${stamp}`)).toBeVisible();
  await expect(page.getByRole("button", { name: "Complete", exact: true }).first()).toBeVisible();
  for (const path of ["/roles", "/admin", "/admin/api-tokens"]) {
    await page.goto(path);
    await expect(page.getByTestId("not-allowed"), path).toBeVisible();
  }
});

test("Viewer: role label says Viewer, NO Complete button, Not-allowed pages instead of a skeleton", async ({ page }) => {
  await uiLogin(page, viewerEmail, PASSWORD);
  await page.getByRole("button", { name: "Account" }).click();
  await expect(page.getByTestId("role-label")).toHaveText("Viewer");
  await page.keyboard.press("Escape");
  await page.goto("/tasks");
  await expect(page.getByText(`Quarterly review ${stamp}`)).toBeVisible();   // may read the task
  await expect(page.getByRole("button", { name: "Complete", exact: true })).toHaveCount(0);
  for (const path of ["/roles", "/admin", "/admin/api-tokens"]) {
    await page.goto(path);
    await expect(page.getByTestId("not-allowed"), path).toBeVisible();
    await expect(page.getByText("Not allowed")).toBeVisible();
  }
});

test("a login with a temporary password reaches only the change-password screen; the API refuses the rest", async ({ page, request }) => {
  await uiLogin(page, tempEmail, TEMP);
  await expect(page.getByRole("heading", { name: /password/i }).first()).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" })).toHaveCount(0);   // no app shell
  const token = await apiLogin(request, tempEmail, TEMP);
  const r = await request.get("/api/dashboard", { headers: auth(token) });
  expect(r.status()).toBe(403);
  expect(r.headers()["x-password-change-required"]).toBe("1");
  expect((await request.get("/api/auth/me", { headers: auth(token) })).status()).toBe(200);
});
