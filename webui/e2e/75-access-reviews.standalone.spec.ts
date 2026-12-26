import { test, expect, APIRequestContext, Page } from "@playwright/test";
import fs from "node:fs";

/**
 * #32 — access review campaigns, end to end in a real browser. One test per manual case in
 * docs/testcases/32.md (TC-01 … TC-16; TC-17 is the psql migration check and TC-18 the local
 * mail-sink check, both run outside the browser).
 *
 * Self-contained: signs up its own organisation and gives it an Admin, an Editor, a Viewer and a
 * "People only" login (a custom role without the access_reviews module). Every address is a
 * placeholder on example.com / example.org.
 */

const PASSWORD = "Passw0rdOne";
const TEMP = "Temp1234x";
const stamp = Date.now();
const NAME = `Q4 privileged access review ${stamp}`;

const day = (offset: number) => new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);
const HEADER = "email,account_name,roles,is_admin,mfa_status,account_type,last_login";
const GOOD_CSV = [
  HEADER,
  `kept.pl@example.com,,Admin;Billing,yes,disabled,user,${day(-5)}`,
  `leaver.pl@example.com,,Viewer,no,enabled,user,${day(-200)}`,
  `stranger@example.org,,Viewer,no,enabled,user,${day(-5)}`,
  `,svc-batch,Batch,no,unknown,service_account,`,
].join("\n") + "\n";
const PEOPLE_CSV = "name,department\nA Person,Ops\n";
const BROKEN_CSV = [HEADER, "not-an-email,,Viewer,no,enabled,user,",
  "ok@example.com,,Viewer,maybe,enabled,user,"].join("\n") + "\n";

const auth = (t: string) => ({ Authorization: `Bearer ${t}` });

let ownerToken = "", ownerEmail = "";
const users: Record<string, string> = {};    // role tag -> email
let campaignId = "";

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
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });
}

function entry(page: Page, account: string) {
  return page.locator(`[data-testid="ar-entry"][data-account="${account}"]`);
}

async function openCampaign(page: Page, who: string, id = campaignId) {
  await uiLogin(page, who);
  await page.goto(`/access-reviews/${id}`);
  await expect(page.getByTestId("ar-title")).toBeVisible();
}

async function chooseFile(page: Page, name: string, body: string) {
  await page.getByLabel("Account list file").setInputFiles({ name, mimeType: "text/csv", buffer: Buffer.from(body) });
}

async function decide(page: Page, account: string, choice: string, note = "") {
  const row = entry(page, account);
  await row.getByRole("button", { name: /^(Decide|Change…)$/ }).click();
  const dlg = page.getByRole("dialog");
  await expect(dlg.getByTestId("ar-decide-account")).toContainText(account);
  await dlg.getByTestId(`ar-choice-${choice}`).click();
  if (note) await dlg.getByLabel("Decision note").fill(note);
  await dlg.getByTestId("ar-save-decision").click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
}

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => {
  ownerEmail = `owner-${stamp}@example.com`;
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Review Owner", email: ownerEmail, password: PASSWORD,
    organisation_name: `Access Review Org ${stamp}`, gst_number: null } });
  expect(s.status(), await s.text()).toBe(201);
  ownerToken = (await s.json()).access_token;

  const roles = await request.get("/api/roles", { headers: auth(ownerToken) });
  const roleIds: Record<string, string> = Object.fromEntries((await roles.json()).map((r: any) => [r.name, r.id]));
  const custom = await request.post("/api/roles", { headers: auth(ownerToken), data: {
    name: "People only", permissions: ["dashboard.view", "people.view"] } });
  expect(custom.status(), await custom.text()).toBe(201);

  users.admin = await makeUser(request, roleIds["Admin"], "admin", "Admin Person");
  users.editor = await makeUser(request, roleIds["Editor"], "editor", "Editor Person");
  users.viewer = await makeUser(request, roleIds["Viewer"], "viewer", "Viewer Person");
  users.peopleonly = await makeUser(request, (await custom.json()).id, "peopleonly", "Peopleonly Person");

  for (const [full_name, email] of [["Kept Placeholder", "kept.pl@example.com"], ["Leaver Placeholder", "leaver.pl@example.com"]]) {
    const p = await request.post("/api/people", { headers: auth(ownerToken), data: { full_name, email } });
    expect(p.status(), await p.text()).toBe(201);
    if (email.startsWith("leaver")) {
      const u = await request.patch(`/api/people/${(await p.json()).id}`, { headers: auth(ownerToken), data: { state: "INACTIVE" } });
      expect(u.status(), await u.text()).toBe(200);
    }
  }
});

/** #80: People, Training and Access reviews live in the People & Access group, which folds. */
async function openPeopleGroup(page: Page) {
  const header = page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: "People & Access section", exact: true });
  if ((await header.getAttribute("aria-expanded")) === "false") await header.click();
}

test("TC-01 Super Admin: nav under People & Access after People, empty list", async ({ page }) => {
  await uiLogin(page, ownerEmail);
  await openPeopleGroup(page);
  const group = page.locator('[data-nav-group="people"]');
  const labels = (await group.getByRole("link").allTextContents()).map((s) => s.trim());
  const i = labels.findIndex((l) => l.startsWith("People"));
  expect(i).toBeGreaterThanOrEqual(0);
  // Training (#31) may also sit right after People; only require Access reviews somewhere after it.
  expect(labels.slice(i + 1).some((l) => /^Access reviews/.test(l))).toBe(true);
  const nav = page.getByRole("link", { name: "Access reviews", exact: true });
  await expect(nav).not.toContainText("New");   // #80: the 1.3 badge is gone
  await nav.click();
  await expect(page).toHaveURL(/\/access-reviews$/);
  await expect(page.getByRole("heading", { name: "Access reviews" })).toBeVisible();
  await expect(page.getByText("Periodic checks of who has access to each system.")).toBeVisible();
  await expect(page.getByTestId("ar-new")).toBeVisible();
  for (const t of ["open", "awaiting", "revoke", "completed"]) await expect(page.getByTestId(`ar-tile-${t}`)).toContainText("0");
  await expect(page.getByText("No access reviews yet. Start one with New campaign.")).toBeVisible();
  await expect(page.getByTestId("ar-view-only")).toHaveCount(0);
});

test("TC-02 Admin: create a draft campaign", async ({ page }) => {
  await uiLogin(page, users.admin);
  await page.goto("/access-reviews");
  await page.getByTestId("ar-new").click();
  await page.getByLabel("Campaign name").fill(NAME);
  await page.getByLabel("Description").fill("Quarterly privileged access check");
  await page.getByLabel("Due date").fill(day(2));
  await page.getByLabel("Owner").selectOption({ label: "Kept Placeholder" });
  await page.getByTestId("ar-save-campaign").click();
  await expect(page).toHaveURL(/\/access-reviews\/[0-9a-f-]{36}$/);
  campaignId = page.url().split("/").pop()!;
  await expect(page.getByTestId("ar-title")).toContainText(NAME);
  await expect(page.getByTestId("ar-status")).toHaveText("Draft");
  await expect(page.getByTestId("ar-sub")).toContainText("Not started");
  await expect(page.getByTestId("ar-sub")).toContainText("owner Kept Placeholder");
  await expect(page.getByTestId("ar-no-sources")).toBeVisible();
  await expect(page.getByTestId("ar-start")).toBeDisabled();
  await page.goto("/access-reviews");
  const row = page.getByTestId("ar-row").filter({ hasText: NAME });
  await expect(row).toContainText("No sources yet");
  await expect(row).toContainText("0%");
  await expect(row).toContainText("Draft");
});

test("TC-03 Admin: template, preview and import a good CSV", async ({ page }) => {
  await openCampaign(page, users.admin);
  await page.getByTestId("ar-import").click();
  const [tpl] = await Promise.all([page.waitForEvent("download"), page.getByTestId("ar-template").click()]);
  expect(tpl.suggestedFilename()).toBe("access-review-template.csv");
  expect(fs.readFileSync(await tpl.path() as string, "utf8").split("\n")[0]).toBe(HEADER);
  await page.getByLabel("Source name").fill("Cloud console");
  await chooseFile(page, "cloud.csv", GOOD_CSV);
  await page.getByTestId("ar-preview").click();
  await expect(page.getByTestId("ar-preview-summary")).toContainText("4 rows · 4 ready · 0 with problems · 2 matched to People · 4 flagged");
  const prev = page.getByTestId("ar-preview-row");
  await expect(prev.filter({ hasText: "kept.pl@example.com" })).toContainText("Admin without MFA");
  await expect(prev.filter({ hasText: "leaver.pl@example.com" })).toContainText("Inactive person");
  await expect(prev.filter({ hasText: "leaver.pl@example.com" })).toContainText("Dormant 90+ days");
  await expect(prev.filter({ hasText: "stranger@example.org" })).toContainText("Orphaned");
  await expect(prev.filter({ hasText: "svc-batch" })).toContainText("Orphaned");
  await page.getByTestId("ar-commit").click();
  await expect(page.getByTestId("ar-notice")).toHaveText("Imported 4 account(s).");
  await expect(page.getByTestId("ar-source")).toContainText("Cloud console");
  await expect(page.getByTestId("ar-source")).toContainText("4 accounts");
  await expect(page.getByTestId("ar-decided")).toHaveText("0 / 4");
  const first = await page.getByTestId("ar-entry").first().getAttribute("data-account");
  expect(["stranger@example.org", "svc-batch"]).toContain(first);   // unmatched first
  await expect(entry(page, "stranger@example.org")).toContainText("No matching person");
  await expect(entry(page, "kept.pl@example.com")).toContainText("Kept Placeholder");
  await expect(entry(page, "kept.pl@example.com")).toContainText("MFA off");
});

test("TC-04 Admin: malformed files are refused with reasons", async ({ page }) => {
  await openCampaign(page, users.admin);
  await page.getByTestId("ar-import").click();
  await page.getByLabel("Source name").fill("Bad list");
  await chooseFile(page, "people.csv", PEOPLE_CSV);
  await page.getByTestId("ar-preview").click();
  await expect(page.getByTestId("ar-import-error")).toContainText("the file needs a header row with an email or account_name column");
  await expect(page.getByTestId("ar-preview-result")).toHaveCount(0);
  await chooseFile(page, "broken.csv", BROKEN_CSV);
  await page.getByTestId("ar-preview").click();
  await expect(page.getByTestId("ar-preview-summary")).toContainText("2 with problems");
  await expect(page.locator('[data-testid="ar-preview-row"][data-error="1"]')).toHaveCount(2);
  await expect(page.getByTestId("ar-preview-result")).toContainText("is not a valid email address");
  await expect(page.getByTestId("ar-preview-result")).toContainText("is_admin must be yes or no");
  await expect(page.getByTestId("ar-preview-blocked")).toBeVisible();
  await expect(page.getByTestId("ar-commit")).toBeDisabled();
  await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByTestId("ar-source")).toHaveCount(1);
  await expect(page.getByTestId("ar-decided")).toHaveText("0 / 4");
});

test("TC-05 Editor: start the campaign", async ({ page }) => {
  await openCampaign(page, users.editor);
  await page.getByTestId("ar-start").click();
  await expect(page.getByTestId("ar-notice")).toContainText("Campaign started");
  await expect(page.getByTestId("ar-status")).toHaveText("In progress");
  await expect(page.getByTestId("ar-sub")).toContainText("Started");
  await expect(page.getByTestId("ar-decide")).toHaveCount(4);
  await page.goto("/access-reviews");
  await expect(page.getByTestId("ar-tile-open")).toContainText("1");
  await expect(page.getByTestId("ar-tile-awaiting")).toContainText("4");
});

test("TC-06 Editor: revoke needs a note; approve and escalate", async ({ page }) => {
  await openCampaign(page, users.editor);
  await entry(page, "kept.pl@example.com").getByTestId("ar-decide").click();
  const dlg = page.getByRole("dialog");
  await expect(dlg.getByText("Decide access")).toBeVisible();
  await dlg.getByTestId("ar-choice-REVOKE").click();
  await expect(dlg.getByTestId("ar-save-decision")).toBeDisabled();
  await dlg.getByLabel("Decision note").fill("Admin without MFA");
  await dlg.getByTestId("ar-save-decision").click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await decide(page, "stranger@example.org", "APPROVED");
  await decide(page, "svc-batch", "ESCALATE", "Ask the platform owner");
  await page.getByTestId("ar-filter-ALL").click();
  await expect(entry(page, "kept.pl@example.com")).toContainText("Revoke");
  await expect(entry(page, "kept.pl@example.com")).toContainText("Not yet actioned");
  await expect(entry(page, "kept.pl@example.com")).toContainText("Editor Person");
  await expect(entry(page, "stranger@example.org")).toContainText("Approved");
  await expect(entry(page, "svc-batch")).toContainText("Escalated");
  await expect(page.getByTestId("ar-breakdown")).toContainText("1 approved");
  await expect(page.getByTestId("ar-breakdown")).toContainText("1 revoke");
  await expect(page.getByTestId("ar-breakdown")).toContainText("1 escalated");
  await expect(page.getByTestId("ar-breakdown")).toContainText("1 pending");
  await expect(page.getByTestId("ar-filter-PENDING")).toContainText("1");
});

test("TC-07 Editor: changing a decision appends history", async ({ page }) => {
  await openCampaign(page, users.editor);
  await page.getByTestId("ar-filter-ALL").click();
  await decide(page, "stranger@example.org", "DEFER", "Revisit next quarter");
  await expect(entry(page, "stranger@example.org")).toContainText("Deferred");
  await entry(page, "stranger@example.org").getByTestId("ar-change").click();
  const dlg = page.getByRole("dialog");
  const rows = dlg.getByTestId("ar-history-row");
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText("Approved");
  await expect(rows.nth(1)).toContainText("Deferred");
  await expect(rows.nth(1)).toContainText("Revisit next quarter");
  await expect(rows.nth(1)).toContainText("Editor Person");
  await expect(dlg.getByText("Decisions are kept as history and cannot be edited. Changing a decision adds a new entry.")).toBeVisible();
  await dlg.getByRole("button", { name: "Cancel" }).click();
});

test("TC-08 Editor: complete is blocked, then closes to pending actions", async ({ page }) => {
  await openCampaign(page, users.editor);
  await page.getByTestId("ar-complete").click();
  await expect(page.getByTestId("ar-error")).toContainText("cannot complete yet: 1 account(s) still have no decision and 1 escalated account(s) still need a final decision");
  await expect(page.getByTestId("ar-status")).toHaveText("In progress");
  await decide(page, "leaver.pl@example.com", "REVOKE", "Left the company");
  await page.getByTestId("ar-filter-ALL").click();
  await decide(page, "svc-batch", "DEFER", "Owner on leave");
  await page.getByTestId("ar-complete").click();
  await expect(page.getByTestId("ar-notice")).toContainText("Review closed. 2 revoke decision(s) still need to be actioned");
  await expect(page.getByTestId("ar-status")).toHaveText("Pending actions");
  await page.getByTestId("ar-filter-ALL").click();
  await expect(page.getByTestId("ar-decide")).toHaveCount(0);
  await expect(page.getByTestId("ar-change")).toHaveCount(0);
  await expect(page.getByTestId("ar-mark-actioned")).toHaveCount(2);
});

test("TC-09 Editor: mark revokes actioned; campaign completes", async ({ page }) => {
  await openCampaign(page, users.editor);
  await page.getByTestId("ar-filter-TO_ACTION").click();
  await entry(page, "kept.pl@example.com").getByTestId("ar-mark-actioned").click();
  await page.getByLabel("Actioned note").fill("Admin role removed in console, ticket OPS-1");
  await page.getByTestId("ar-save-actioned").click();
  await expect(page.getByTestId("ar-notice")).toHaveText("Revoke marked actioned.");
  await expect(page.getByTestId("ar-status")).toHaveText("Pending actions");
  await expect(page.getByTestId("ar-filter-TO_ACTION")).toContainText("1");
  await entry(page, "leaver.pl@example.com").getByTestId("ar-mark-actioned").click();
  await page.getByLabel("Actioned note").fill("Account disabled");
  await page.getByTestId("ar-save-actioned").click();
  await expect(page.getByTestId("ar-notice")).toContainText("the review is now completed");
  await expect(page.getByTestId("ar-status")).toHaveText("Completed");
  await page.getByTestId("ar-filter-ALL").click();
  await expect(entry(page, "kept.pl@example.com").getByTestId("ar-actioned-state")).toContainText("Actioned");
  await entry(page, "kept.pl@example.com").getByTestId("ar-history").click();
  const dlg = page.getByRole("dialog");
  await expect(dlg.getByText("Decision history")).toBeVisible();
  await expect(dlg.getByTestId("ar-actioned-detail")).toContainText("by Editor Person: Admin role removed in console, ticket OPS-1");
  await expect(dlg.getByTestId("ar-save-decision")).toHaveCount(0);
  await dlg.getByRole("button", { name: "Done" }).click();
  const tasks = await page.request.get("/api/tasks", { headers: auth(ownerToken) });
  expect(tasks.status()).toBe(200);
  expect(JSON.stringify(await tasks.json())).not.toContain("kept.pl@example.com");
});

test("TC-10 Admin: pack downloads as PDF and DOCX", async ({ page }) => {
  await openCampaign(page, users.admin);
  const [pdf] = await Promise.all([page.waitForEvent("download"), page.getByTestId("ar-pack-pdf").click()]);
  expect(pdf.suggestedFilename()).toBe(`Access review- ${NAME}.pdf`);
  expect(fs.readFileSync(await pdf.path() as string).subarray(0, 4).toString()).toBe("%PDF");
  const [docx] = await Promise.all([page.waitForEvent("download"), page.getByTestId("ar-pack-docx").click()]);
  expect(docx.suggestedFilename()).toBe(`Access review- ${NAME}.docx`);
  const bytes = fs.readFileSync(await docx.path() as string);
  expect(bytes.subarray(0, 2).toString()).toBe("PK");
  expect(bytes.toString("latin1")).toContain("word/document.xml");
  await docx.saveAs(test.info().outputPath("pack.docx"));
});

test("TC-11 Admin: store the pack as a document", async ({ page }) => {
  await openCampaign(page, users.admin);
  await page.getByTestId("ar-store-doc").click();
  await expect(page.getByTestId("ar-notice")).toHaveText("Evidence pack stored as a document (version 1.0).");
  const link = page.getByTestId("ar-doc-link");
  await expect(link).toContainText(`Access review: ${NAME} v1.0`);
  await link.click();
  await expect(page).toHaveURL(/\/documents\/[0-9a-f-]{36}/);
  await expect(page.getByText(`Access review: ${NAME}`).first()).toBeVisible();
});

test("TC-12 Viewer: read-only workspace, history and downloads", async ({ page }) => {
  await uiLogin(page, users.viewer);
  await openPeopleGroup(page);
  await expect(page.getByRole("link", { name: /Access reviews/ })).toBeVisible();
  await page.goto("/access-reviews");
  await expect(page.getByTestId("ar-view-only")).toBeVisible();
  await expect(page.getByTestId("ar-new")).toHaveCount(0);
  await page.getByTestId("ar-row").filter({ hasText: NAME }).click();
  await expect(page.getByTestId("ar-title")).toContainText(NAME);
  await expect(page.getByTestId("ar-view-only")).toBeVisible();
  await page.getByTestId("ar-filter-ALL").click();
  for (const id of ["ar-import", "ar-start", "ar-complete", "ar-decide", "ar-change", "ar-mark-actioned",
                    "ar-store-doc", "ar-cancel", "ar-delete", "ar-edit"])
    await expect(page.getByTestId(id)).toHaveCount(0);
  await entry(page, "stranger@example.org").getByTestId("ar-history").click();
  const dlg = page.getByRole("dialog");
  await expect(dlg.getByText("Decision history")).toBeVisible();
  await expect(dlg.getByTestId("ar-history-row")).toHaveCount(2);
  await expect(dlg.getByTestId("ar-save-decision")).toHaveCount(0);
  await dlg.getByRole("button", { name: "Done" }).click();
  const [pdf] = await Promise.all([page.waitForEvent("download"), page.getByTestId("ar-pack-pdf").click()]);
  expect(fs.readFileSync(await pdf.path() as string).subarray(0, 4).toString()).toBe("%PDF");
  const [docx] = await Promise.all([page.waitForEvent("download"), page.getByTestId("ar-pack-docx").click()]);
  expect(fs.readFileSync(await docx.path() as string).subarray(0, 2).toString()).toBe("PK");
});

test("TC-13 People only: no nav, Not allowed, API 403", async ({ page, request }) => {
  await uiLogin(page, users.peopleonly);
  // Its only group, so it is open on a first visit.
  await expect(page.getByRole("link", { name: "People" })).toBeVisible();
  await expect(page.getByRole("link", { name: /Access reviews/ })).toHaveCount(0);
  for (const url of ["/access-reviews", `/access-reviews/${campaignId}`]) {
    await page.goto(url);
    await expect(page.getByTestId("not-allowed")).toBeVisible();
    await expect(page.getByText("Your role does not include access to access reviews")).toBeVisible();
  }
  const t = await apiLogin(request, users.peopleonly, PASSWORD);
  expect((await request.get("/api/access-reviews", { headers: auth(t) })).status()).toBe(403);
  expect((await request.get(`/api/access-reviews/${campaignId}/pack.pdf`, { headers: auth(t) })).status()).toBe(403);
});

test("TC-14 Admin and Editor: delete a draft, cancel a running campaign", async ({ page }) => {
  page.on("dialog", (d) => d.accept());
  await uiLogin(page, users.admin);
  await page.goto("/access-reviews");
  await page.getByTestId("ar-new").click();
  await page.getByLabel("Campaign name").fill(`Throwaway draft ${stamp}`);
  await page.getByTestId("ar-save-campaign").click();
  await expect(page.getByTestId("ar-status")).toHaveText("Draft");
  await page.getByTestId("ar-delete").click();
  await expect(page).toHaveURL(/\/access-reviews$/);
  await expect(page.getByTestId("ar-row").filter({ hasText: `Throwaway draft ${stamp}` })).toHaveCount(0);

  await page.getByTestId("ar-new").click();
  await page.getByLabel("Campaign name").fill(`Cancelled run ${stamp}`);
  await page.getByTestId("ar-save-campaign").click();
  await page.getByTestId("ar-import").click();
  await page.getByLabel("Source name").fill("Cloud console");
  await chooseFile(page, "cloud.csv", GOOD_CSV);
  await page.getByTestId("ar-preview").click();
  await page.getByTestId("ar-commit").click();
  await page.getByTestId("ar-start").click();
  await expect(page.getByTestId("ar-status")).toHaveText("In progress");
  await page.getByTestId("ar-cancel").click();
  await expect(page.getByTestId("ar-status")).toHaveText("Cancelled");
  for (const id of ["ar-decide", "ar-import", "ar-complete", "ar-cancel"]) await expect(page.getByTestId(id)).toHaveCount(0);
  await page.goto("/access-reviews");
  await expect(page.getByTestId("ar-row").filter({ hasText: `Cancelled run ${stamp}` })).toHaveAttribute("data-status", "CANCELLED");

  // a draft seen by the Editor: Cancel yes, Delete no (Editor has no delete)
  const d = await page.request.post("/api/access-reviews", { headers: auth(ownerToken), data: { name: `Editor draft ${stamp}` } });
  const draftId = (await d.json()).id;
  await page.evaluate(() => localStorage.clear());
  await openCampaign(page, users.editor, draftId);
  await expect(page.getByTestId("ar-cancel")).toBeVisible();
  await expect(page.getByTestId("ar-delete")).toHaveCount(0);
});

test("TC-15 Editor: edit due date and owner", async ({ page, request }) => {
  const c = await request.post("/api/access-reviews", { headers: auth(ownerToken), data: { name: `Editable ${stamp}` } });
  const id = (await c.json()).id;
  await openCampaign(page, users.editor, id);
  await page.getByTestId("ar-edit").click();
  await page.getByLabel("Due date").fill(day(9));
  await page.getByLabel("Owner").selectOption({ label: "Editor Person" });
  await page.getByTestId("ar-save-campaign").click();
  await expect(page.getByTestId("ar-sub")).toContainText("owner Editor Person");
  const due = new Date(`${day(9)}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
  await expect(page.getByTestId("ar-sub")).toContainText(`due ${due}`);
  await page.goto("/access-reviews");
  await expect(page.getByTestId("ar-row").filter({ hasText: `Editable ${stamp}` })).toContainText(due);
});

test("TC-16 Another organisation cannot see the campaign", async ({ page, request }) => {
  const email = `other-${stamp}@example.com`;
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Other Owner", email, password: PASSWORD, organisation_name: `Other Org ${stamp}`, gst_number: null } });
  expect(s.status(), await s.text()).toBe(201);
  await uiLogin(page, email);
  await page.goto(`/access-reviews/${campaignId}`);
  await expect(page.getByText("This access review could not be found.")).toBeVisible();
  await page.goto("/access-reviews");
  await expect(page.getByTestId("ar-row")).toHaveCount(0);
  const t = (await s.json()).access_token;
  expect((await request.get(`/api/access-reviews/${campaignId}/entries`, { headers: auth(t) })).status()).toBe(404);
});

test("TC-19 Role matrix on a running campaign", async ({ page, request }) => {
  const c = await request.post("/api/access-reviews", { headers: auth(ownerToken), data: { name: `Role matrix ${stamp}` } });
  const id = (await c.json()).id;
  const up = await request.post(`/api/access-reviews/${id}/sources`, { headers: auth(ownerToken), multipart: {
    name: "Matrix source", file: { name: "m.csv", mimeType: "text/csv", buffer: Buffer.from(GOOD_CSV) } } });
  expect(up.status(), await up.text()).toBe(201);
  expect((await request.post(`/api/access-reviews/${id}/start`, { headers: auth(ownerToken) })).status()).toBe(200);

  const roles: [string, string, boolean, string | null][] = [
    ["Super Admin", ownerEmail, true, "stranger@example.org"],
    ["Admin", users.admin, true, "svc-batch"],
    ["Editor", users.editor, true, null],
    ["Viewer", users.viewer, false, null],
  ];
  for (const [role, email, canRun, decideOn] of roles) {
    await page.evaluate(() => localStorage.clear()).catch(() => {});
    await openCampaign(page, email, id);
    await expect(page.getByTestId("ar-status"), role).toHaveText("In progress");
    await expect(page.getByTestId("ar-import"), role).toHaveCount(canRun ? 1 : 0);
    await expect(page.getByTestId("ar-complete"), role).toHaveCount(canRun ? 1 : 0);
    await expect(page.getByTestId("ar-view-only"), role).toHaveCount(canRun ? 0 : 1);
    await expect(page.getByTestId("ar-decide").first(), role).toHaveCount(canRun ? 1 : 0);
    await expect(page.getByTestId("ar-pack-pdf"), role).toBeVisible();
    await expect(page.getByTestId("ar-pack-docx"), role).toBeVisible();
    if (decideOn) {
      await decide(page, decideOn, "APPROVED");
      await page.getByTestId("ar-filter-ALL").click();
      await expect(entry(page, decideOn), role).toContainText("Approved");
    }
  }
  await page.evaluate(() => localStorage.clear());
  await uiLogin(page, users.peopleonly);
  await page.goto(`/access-reviews/${id}`);
  await expect(page.getByTestId("not-allowed")).toBeVisible();
});
