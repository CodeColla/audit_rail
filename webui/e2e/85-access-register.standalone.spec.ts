import { test, expect, APIRequestContext, Page } from "@playwright/test";

/**
 * #85 — the employee access register, end to end in a real browser: create an application,
 * import its account list (one account matched to nobody, one admin without MFA), launch an
 * access review from the register, decide REVOKE, mark it actioned, and see the grant REVOKED in
 * the register and on the person's access page. Plus the nav: a custom role holding only
 * access_register.view reaches /access-register (and not /access-reviews) through the one
 * "Access reviews" sidebar item, which spec 81's fixed role list cannot express.
 *
 * Self-contained: signs up its own organisation. Every name and address is a placeholder on
 * example.com / example.org.
 */

const PASSWORD = "Passw0rdOne";
const TEMP = "Temp1234x";
const stamp = Date.now();
const APP = `Ledger Placeholder ${stamp}`;

const day = (offset: number) => new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);
const ACCOUNTS_CSV = [
  "account_name,email,role,privilege_level,mfa_status,access_type,last_login",
  `alpha.pl,alpha.pl@example.com,Approver,STANDARD,enabled,user,${day(-3)}`,
  `bravo.pl,bravo.pl@example.com,Administrator,ADMIN,disabled,user,${day(-2)}`,
  `charlie.pl,charlie.pl@example.com,Viewer,STANDARD,enabled,user,${day(-40)}`,
  `stranger.pl,stranger@example.org,Viewer,STANDARD,enabled,user,${day(-1)}`,
  `svc-ledger,,Batch,STANDARD,unknown,service_account,`,
].join("\n") + "\n";

const auth = (t: string) => ({ Authorization: `Bearer ${t}` });

let ownerToken = "", ownerEmail = "";
const users: Record<string, string> = {};
const personIds: Record<string, string> = {};
let appId = "", campaignId = "";

async function apiLogin(request: APIRequestContext, email: string, password: string) {
  const r = await request.post("/api/auth/login", { data: { email, password } });
  expect(r.status(), await r.text()).toBe(200);
  return (await r.json()).access_token as string;
}

async function makeUser(request: APIRequestContext, roleId: string, tag: string, fullName: string) {
  const email = `${tag}-${stamp}@example.com`;
  const p = await request.post("/api/people", { headers: auth(ownerToken), data: { full_name: fullName, email } });
  expect(p.status(), await p.text()).toBe(201);
  const inv = await request.post(`/api/people/${(await p.json()).id}/invite`, { headers: auth(ownerToken),
    data: { role_id: roleId, password: TEMP } });
  expect(inv.status(), await inv.text()).toBe(201);
  const t = await apiLogin(request, email, TEMP);
  const c = await request.post("/api/auth/change-password", { headers: auth(t),
    data: { current_password: TEMP, new_password: PASSWORD } });
  expect(c.status(), await c.text()).toBe(200);
  return email;
}

async function uiLogin(page: Page, email: string) {
  await page.goto("/login");
  await page.evaluate(() => localStorage.clear());
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });
}

const grantRow = (page: Page, account: string) =>
  page.locator(`[data-testid="reg-grant-row"][data-account="${account}"]`);
const entry = (page: Page, account: string) =>
  page.locator(`[data-testid="ar-entry"][data-account="${account}"]`);

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => {
  ownerEmail = `owner-${stamp}@example.com`;
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Register Owner", email: ownerEmail, password: PASSWORD,
    organisation_name: `Access Register Org ${stamp}`, gst_number: null } });
  expect(s.status(), await s.text()).toBe(201);
  ownerToken = (await s.json()).access_token;

  const roles = await request.get("/api/roles", { headers: auth(ownerToken) });
  const roleIds: Record<string, string> = Object.fromEntries((await roles.json()).map((r: any) => [r.name, r.id]));
  const only = await request.post("/api/roles", { headers: auth(ownerToken), data: {
    name: "Register only", permissions: ["dashboard.view", "access_register.view"] } });
  expect(only.status(), await only.text()).toBe(201);
  users.viewer = await makeUser(request, roleIds["Viewer"], "viewer", "Viewer Person");
  users.registeronly = await makeUser(request, (await only.json()).id, "registeronly", "Registeronly Person");

  for (const [full_name, email] of [["Alpha Placeholder", "alpha.pl@example.com"],
    ["Bravo Placeholder", "bravo.pl@example.com"], ["Charlie Placeholder", "charlie.pl@example.com"]]) {
    const p = await request.post("/api/people", { headers: auth(ownerToken), data: { full_name, email } });
    expect(p.status(), await p.text()).toBe(201);
    personIds[full_name] = (await p.json()).id;
  }
  // Charlie has left: the register lists their live account under Leavers.
  const u = await request.patch(`/api/people/${personIds["Charlie Placeholder"]}`, { headers: auth(ownerToken),
    data: { state: "INACTIVE" } });
  expect(u.status(), await u.text()).toBe(200);
});

test("TC-01 create an application; the register sits beside Access reviews", async ({ page }) => {
  await uiLogin(page, ownerEmail);
  await page.goto("/access-reviews");
  const tabs = page.locator("[data-section-tabs]");
  await expect(tabs.getByRole("tab", { name: "Access register" })).toBeVisible();
  await tabs.getByRole("tab", { name: "Access register" }).click();
  await expect(page).toHaveURL(/\/access-register$/);

  await page.getByTestId("reg-new-app").click();
  const dlg = page.getByRole("dialog");
  await dlg.getByTestId("reg-app-name").fill(APP);
  await dlg.getByLabel("Criticality").selectOption("HIGH");
  await dlg.getByLabel("Privileged roles").fill("Administrator");
  await dlg.getByLabel("Review frequency in months").fill("6");
  await dlg.getByTestId("reg-app-save").click();
  await expect(page).toHaveURL(/\/access-register\/apps\//);
  appId = page.url().split("/apps/")[1];
  await expect(page.getByTestId("reg-app-drawer")).toBeVisible();
});

test("TC-02 import five accounts: preview, then apply", async ({ page }) => {
  await uiLogin(page, ownerEmail);
  await page.goto(`/access-register/apps/${appId}`);
  await page.getByTestId("reg-import").click();
  const dlg = page.getByRole("dialog");
  await dlg.getByLabel("Account export file").setInputFiles({ name: "ledger.csv", mimeType: "text/csv",
    buffer: Buffer.from(ACCOUNTS_CSV) });
  await dlg.getByTestId("reg-preview").click();
  await expect(dlg.getByTestId("reg-preview-summary")).toContainText("5 new");
  await expect(dlg.locator('[data-testid="reg-preview-row"][data-action="new"]')).toHaveCount(5);
  await expect(dlg.getByTestId("reg-preview-result")).toContainText("Admin without MFA");
  await dlg.getByTestId("reg-commit").click();
  await expect(page.getByTestId("reg-notice")).toContainText("5 new");

  await expect(grantRow(page, "bravo.pl")).toContainText("MFA off");
  await expect(grantRow(page, "stranger.pl")).toContainText("No matching person");
  await expect(grantRow(page, "alpha.pl")).toContainText("Alpha Placeholder");

  await page.goto("/access-register");
  await page.getByTestId("reg-view-leavers").click();
  await expect(page.locator('[data-testid="reg-leaver-row"][data-account="charlie.pl"]')).toBeVisible();
});

test("TC-03 launch a review from the register; register entries carry the badge", async ({ page }) => {
  await uiLogin(page, ownerEmail);
  await page.goto("/access-register");
  await page.getByTestId("reg-launch").click();
  const dlg = page.getByRole("dialog");
  await dlg.getByLabel("Campaign name").fill(`Ledger review ${stamp}`);
  await dlg.getByRole("checkbox", { name: APP }).check();
  await dlg.getByTestId("reg-launch-confirm").click();
  await expect(page).toHaveURL(/\/access-reviews\/[0-9a-f-]+$/);
  campaignId = page.url().split("/access-reviews/")[1];

  await expect(page.getByTestId("ar-source")).toContainText(APP);
  await expect(page.getByTestId("ar-source")).toContainText("Register");
  await page.getByTestId("ar-start").click();
  await expect(page.getByTestId("ar-status")).toContainText(/in progress/i);
  await page.getByTestId("ar-filter-ALL").click();
  await expect(page.locator('[data-testid="ar-entry"]')).toHaveCount(5);
  await expect(entry(page, "bravo.pl@example.com").getByTestId("ar-register-badge")).toBeVisible();
});

test("TC-04 REVOKE moves the grant to pending revoke; actioned moves it to revoked", async ({ page }) => {
  await uiLogin(page, ownerEmail);
  await page.goto(`/access-reviews/${campaignId}`);
  const row = entry(page, "bravo.pl@example.com");
  await row.getByTestId("ar-decide").click();
  const dlg = page.getByRole("dialog");
  await dlg.getByTestId("ar-choice-REVOKE").click();
  await dlg.getByLabel("Decision note").fill("Administrator no longer needed");
  await dlg.getByTestId("ar-save-decision").click();
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await page.goto(`/access-register/apps/${appId}`);
  await expect(grantRow(page, "bravo.pl")).toHaveAttribute("data-status", "PENDING_REVOKE");

  await page.goto(`/access-reviews/${campaignId}`);
  await page.getByTestId("ar-filter-ALL").click();
  await entry(page, "bravo.pl@example.com").getByTestId("ar-mark-actioned").click();
  const act = page.getByRole("dialog");
  await act.getByLabel("Actioned note").fill("Removed the administrator role in the ledger console");
  await act.getByTestId("ar-save-actioned").click();
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await page.goto(`/access-register/apps/${appId}`);
  await expect(grantRow(page, "bravo.pl")).toHaveAttribute("data-status", "REVOKED");
  await grantRow(page, "bravo.pl").click();
  const detail = page.getByRole("dialog");
  await expect(detail.getByTestId("reg-grant-reviews")).toContainText(`Ledger review ${stamp}`);
  await expect(detail.locator('[data-testid="reg-event"][data-kind="STATUS"]')).toHaveCount(2);
  await detail.getByRole("button", { name: "Close" }).click();

  await page.goto(`/access-register/people/${personIds["Bravo Placeholder"]}`);
  await expect(page.locator('[data-testid="reg-grant-row"][data-account="bravo.pl"]')).toHaveCount(0);
  await page.getByTestId("reg-show-revoked").check();
  await expect(page.locator('[data-testid="reg-grant-row"][data-account="bravo.pl"]')).toHaveAttribute("data-status", "REVOKED");
});

test("TC-05 the People drawer links to a person's access", async ({ page }) => {
  await uiLogin(page, ownerEmail);
  await page.goto("/people");
  await page.getByText("Alpha Placeholder").first().click();
  await expect(page.getByTestId("person-access-card")).toContainText("Access (1 application)");
  await page.getByTestId("person-access-card").getByRole("link", { name: "View access" }).click();
  await expect(page).toHaveURL(new RegExp(`/access-register/people/${personIds["Alpha Placeholder"]}$`));
});

test("TC-06 a Viewer reads the register but cannot change it", async ({ page }) => {
  await uiLogin(page, users.viewer);
  await page.goto("/access-register");
  await expect(page.getByTestId("reg-summary")).toBeVisible();
  await expect(page.getByTestId("reg-new-app")).toHaveCount(0);
  await expect(page.getByTestId("reg-launch")).toHaveCount(0);
  await page.goto(`/access-register/apps/${appId}`);
  await expect(page.getByTestId("reg-app-drawer")).toBeVisible();
  await expect(page.getByTestId("reg-import")).toHaveCount(0);
});

test("TC-07 only access_register.view: the sidebar lands on the register, no tab bar", async ({ page }) => {
  await uiLogin(page, users.registeronly);
  const item = page.locator("aside").getByRole("link", { name: "Access reviews" });
  await expect(item).toHaveAttribute("href", "/access-register");
  await item.click();
  await expect(page).toHaveURL(/\/access-register$/);
  await expect(page.getByTestId("reg-summary")).toBeVisible();
  await expect(page.locator("[data-section-tabs]")).toHaveCount(0);
  await page.goto("/access-reviews");
  await expect(page.getByTestId("not-allowed")).toBeVisible();
});
