import { test, expect, APIRequestContext, Browser, Page } from "@playwright/test";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * #33 — public trust page with an optional NDA gate, end to end in a real browser. One test per
 * manual case in docs/testcases/33.md (TC-01 … TC-20).
 *
 * Self-contained: signs up its own organisation, gives it an Admin, an Editor and a Viewer, and
 * publishes five documents through the API. Staff run in signed-in pages; the visitor is a fresh
 * browser context that has never signed in. Mail is off, so links are read from the copy dialog.
 *
 * TC-14 needs a grant whose expiry has passed. Hooks stay off, so the spec backdates that one row
 * through a short Python call on the same database the API uses (E2E_DATABASE_URL, as the app
 * role with the tenant scope set), the way an expiry date would simply arrive.
 */

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..", "..");
const DB_URL = process.env.E2E_DATABASE_URL ?? "postgresql+psycopg://audit:audit@localhost:5434/audit_rail_e2e";

const PASSWORD = "Passw0rdOne";
const TEMP = "Temp1234x";
const stamp = Date.now();
const SLUG = `trust-${stamp}`;
const SLUG2 = `other-${stamp}`;
const DOCS = ["Information Security Policy", "SOC 2 readiness summary", "Penetration test summary",
  "Access Control Policy", "Mutual NDA"];
const FUTURE = "2099-12-31";

const auth = (t: string) => ({ Authorization: `Bearer ${t}` });

let ownerToken = "", tenantId = "";
let ownerEmail = "", adminEmail = "", editorEmail = "", viewerEmail = "", viewerToken = "";
const docId: Record<string, string> = {};
let accessLink = "", accessLink2 = "", ndaLink = "";
let ndaRequestEmail = "", rotateEmail = "";

async function apiLogin(request: APIRequestContext, email: string, password: string) {
  const r = await request.post("/api/auth/login", { data: { email, password } });
  expect(r.status(), await r.text()).toBe(200);
  return (await r.json()).access_token as string;
}

async function makeUser(request: APIRequestContext, roleId: string, tag: string) {
  const email = `${tag}-${stamp}@example.com`;
  const p = await request.post("/api/people", { headers: auth(ownerToken),
    data: { full_name: `${tag[0].toUpperCase()}${tag.slice(1)} Person`, email } });
  expect(p.status(), await p.text()).toBe(201);
  const inv = await request.post(`/api/people/${(await p.json()).id}/invite`, { headers: auth(ownerToken),
    data: { role_id: roleId, password: TEMP } });
  expect(inv.status(), await inv.text()).toBe(201);
  const t = await apiLogin(request, email, TEMP);
  const c = await request.post("/api/auth/change-password", { headers: auth(t),
    data: { current_password: TEMP, new_password: PASSWORD } });
  expect(c.status(), await c.text()).toBe(200);
  return { email, token: await apiLogin(request, email, PASSWORD) };
}

async function publishDoc(request: APIRequestContext, token: string, owner: string, title: string) {
  const h = auth(token);
  const r = await request.post("/api/documents", { headers: h, data: {
    title, owner_person_id: owner, document_type: "POLICY",
    content: `# ${title}\n\nThis is the ${title.toLowerCase()} text.` } });
  expect(r.status(), await r.text()).toBe(201);
  const { id, version_id } = await r.json();
  const sub = await request.post(`/api/documents/${id}/versions/${version_id}/submit`, { headers: h,
    data: { threshold_required: 1, approver_person_ids: [owner] } });
  expect(sub.status(), await sub.text()).toBe(201);
  await request.post(`/api/documents/approvals/${(await sub.json()).approval_id}/decide`, { headers: h,
    data: { approver_person_id: owner, state: "APPROVED" } });
  const p = await request.post(`/api/documents/${id}/versions/${version_id}/publish`, { headers: h });
  expect(p.status(), await p.text()).toBe(200);
  return id as string;
}

async function uiLogin(page: Page, email: string) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });
}

async function trustAdmin(page: Page, email: string) {
  await uiLogin(page, email);
  // #80: Trust page is a Settings tab. Settings opens the first tab the role holds: General for an
  // admin, the Trust page itself for an Editor (its only one, so no tab bar).
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page).toHaveURL(/\/admin(\/trust)?$/);
  if (!/\/admin\/trust$/.test(page.url()))
    await page.getByRole("tablist", { name: "Settings" }).getByRole("tab", { name: "Trust page" }).click();
  await expect(page.getByRole("heading", { name: "Trust page", exact: true })).toBeVisible();
}

async function visitor(browser: Browser) {
  const ctx = await browser.newContext();
  return ctx.newPage();
}

function requestRow(page: Page, text: string) {
  return page.getByTestId("trust-request-row").filter({ hasText: text });
}

async function chip(page: Page, name: RegExp) {
  await page.getByRole("button", { name }).first().click();
}

async function requestAccess(page: Page, title: string, email: string, name = "Jordan Lee",
  company = "Example Bank Ltd") {
  await page.getByTestId("private-doc").filter({ hasText: title }).getByRole("button", { name: "Request access" }).click();
  const dlg = page.getByRole("dialog");
  await expect(dlg.getByText(title)).toBeVisible();
  await dlg.getByLabel("Your name").fill(name);
  await dlg.getByLabel("Company").fill(company);
  await dlg.getByLabel("Work email").fill(email);
  return dlg;
}

async function copiedLink(page: Page) {
  const dlg = page.getByRole("dialog");
  const url = await dlg.getByTestId("copy-link").inputValue();
  await dlg.getByRole("button", { name: "Done" }).click();
  return new URL(url).pathname;
}

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => {
  ownerEmail = `owner-${stamp}@example.com`;
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Trust Owner", email: ownerEmail, password: PASSWORD,
    organisation_name: `Northwind Example ${stamp}`, gst_number: null } });
  expect(s.status(), await s.text()).toBe(201);
  ({ access_token: ownerToken, tenant_id: tenantId } = await s.json());
  const roles = await request.get("/api/roles", { headers: auth(ownerToken) });
  const roleIds: Record<string, string> = Object.fromEntries((await roles.json()).map((r: any) => [r.name, r.id]));
  ({ email: adminEmail } = await makeUser(request, roleIds["Admin"], "admin"));
  ({ email: editorEmail } = await makeUser(request, roleIds["Editor"], "editor"));
  ({ email: viewerEmail, token: viewerToken } = await makeUser(request, roleIds["Viewer"], "viewer"));
  const owner = await request.post("/api/people", { headers: auth(ownerToken),
    data: { full_name: "Doc Owner", email: `docowner-${stamp}@example.com` } });
  const ownerId = (await owner.json()).id;
  for (const title of DOCS) docId[title] = await publishDoc(request, ownerToken, ownerId, title);
});

test("TC-01 Super Admin finds Trust page under Settings with defaults", async ({ page }) => {
  await uiLogin(page, ownerEmail);
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  const tabs = page.getByRole("tablist", { name: "Settings" });
  await expect(tabs.getByRole("tab", { name: "API tokens" })).toBeVisible();
  await tabs.getByRole("tab", { name: "Trust page" }).click();
  await expect(page).toHaveURL(/\/admin\/trust$/);
  await expect(page.getByText("Settings · Organisation")).toBeVisible();
  await expect(page.getByRole("button", { name: "Save", exact: true })).toBeVisible();
  await expect(page.getByLabel("Public address")).not.toHaveValue("");
  await expect(page.getByRole("switch", { name: "Published" })).not.toBeChecked();
  await expect(page.getByTestId("trust-doc-row")).toHaveCount(5);
  for (const title of DOCS) await expect(page.getByLabel(`Visibility of ${title}`)).toHaveValue("NONE");
  await expect(page.getByText("No requests here.")).toBeVisible();
});

test("TC-02 Super Admin sets document visibility", async ({ page }) => {
  await trustAdmin(page, ownerEmail);
  await page.getByLabel("Visibility of Information Security Policy").selectOption("PUBLIC");
  await expect(page.getByLabel("Visibility of Information Security Policy")).toHaveValue("PUBLIC");
  await page.getByLabel("Visibility of SOC 2 readiness summary").selectOption("PRIVATE");
  await expect(page.getByLabel("Visibility of SOC 2 readiness summary")).toHaveValue("PRIVATE");
  await page.getByLabel("Visibility of Penetration test summary").selectOption("PRIVATE");
  await expect(page.getByLabel("Visibility of Penetration test summary")).toHaveValue("PRIVATE");
  await page.reload();
  await expect(page.getByLabel("Visibility of Information Security Policy")).toHaveValue("PUBLIC");
  await expect(page.getByLabel("Visibility of Penetration test summary")).toHaveValue("PRIVATE");

  await page.goto(`/documents/${docId["Access Control Policy"]}`);
  await page.getByRole("button", { name: "Compliance", exact: true }).click();
  const rail = page.getByRole("complementary", { name: "Compliance" });
  await expect(rail.getByText("not shown")).toBeVisible();
  await rail.getByRole("button", { name: "Edit details" }).click();
  await expect(rail.getByLabel("Trust page visibility")).toHaveValue("NONE");
  await rail.getByRole("button", { name: "Save" }).click();
  await expect(rail.getByRole("button", { name: "Edit details" })).toBeVisible();
  await page.goto(`/documents/${docId["Information Security Policy"]}`);
  await page.getByRole("button", { name: "Compliance", exact: true }).click();
  await expect(page.getByRole("complementary", { name: "Compliance" }).getByText("public", { exact: true })).toBeVisible();
});

test("TC-03 Super Admin publishes the page; reserved address refused", async ({ page }) => {
  await trustAdmin(page, ownerEmail);
  await page.getByLabel("Public address").fill("admin");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("reserved");
  await page.getByLabel("Public address").fill(SLUG);
  await page.getByLabel("Headline").fill("Security and compliance at Northwind Example");
  await page.getByLabel("Introduction").fill("We protect customer data. <b>bold</b> and **markdown**.");
  await page.getByLabel("NDA document").selectOption("");
  await page.getByRole("switch", { name: "Published" }).check();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("Saved.");
  const preview = page.getByRole("link", { name: "Preview page" });
  await expect(preview).toHaveAttribute("href", `/trust/${SLUG}`);
});

test("TC-04 Anonymous sees public docs, private titles, and downloads a public PDF", async ({ browser }) => {
  const v = await visitor(browser);
  await v.goto(`/trust/${SLUG}`);
  await expect(v.getByTestId("trust-headline")).toHaveText("Security and compliance at Northwind Example");
  await expect(v.getByTestId("trust-org")).toContainText("Northwind Example");
  const intro = v.getByTestId("trust-intro");
  await expect(intro.locator("strong")).toHaveText("markdown");
  await expect(intro).toContainText("<b>bold</b>");
  await expect(intro.locator("b")).toHaveCount(0);
  await expect(v.getByTestId("trust-certs")).toBeVisible();
  await expect(v.getByTestId("public-doc")).toHaveCount(1);
  await expect(v.getByTestId("public-doc")).toContainText("Information Security Policy");
  await expect(v.getByTestId("public-doc")).toContainText("PDF · v1.0");
  await expect(v.getByTestId("private-doc")).toHaveCount(2);
  for (const t of ["SOC 2 readiness summary", "Penetration test summary"])
    await expect(v.getByTestId("private-doc").filter({ hasText: t }).getByRole("button", { name: "Request access" })).toBeVisible();
  await expect(v.getByText("Access Control Policy")).toHaveCount(0);
  await expect(v.getByText("Mutual NDA")).toHaveCount(0);
  await expect(v.getByRole("button", { name: "Sign in" })).toHaveCount(0);
  const dl = v.waitForEvent("download");
  await v.getByTestId("public-doc").getByRole("button", { name: "Download" }).click();
  const file = await dl;
  expect(file.suggestedFilename()).toMatch(/Information Security Policy v1\.0\.pdf/);
  const bytes = fs.readFileSync(await file.path());
  expect(bytes.subarray(0, 4).toString()).toBe("%PDF");
});

test("TC-05 Anonymous: unknown and unpublished addresses look the same", async ({ browser, request }) => {
  const v = await visitor(browser);
  await v.goto("/trust/does-not-exist-xyz");
  await expect(v.getByText("This trust page does not exist")).toBeVisible();
  const cur = await (await request.get("/api/org/trust", { headers: auth(ownerToken) })).json();
  const put = (pub: boolean) => request.put("/api/org/trust", { headers: auth(ownerToken), data: {
    slug: cur.slug, headline: cur.headline, intro_markdown: cur.intro_markdown,
    nda_document_id: cur.nda_document_id, is_published: pub, show_certifications: cur.show_certifications } });
  expect((await put(false)).status()).toBe(200);
  await v.goto(`/trust/${SLUG}`);
  await expect(v.getByText("This trust page does not exist")).toBeVisible();
  expect((await put(true)).status()).toBe(200);
  await v.reload();
  await expect(v.getByTestId("trust-headline")).toBeVisible();
});

test("TC-06 Anonymous requests access (no NDA); a repeat creates nothing", async ({ browser, request }) => {
  const v = await visitor(browser);
  await v.goto(`/trust/${SLUG}`);
  const email = `jordan-${stamp}@bank.example`;
  const dlg = await requestAccess(v, "SOC 2 readiness summary", email);
  await expect(dlg.getByText("The team reviews every request")).toBeVisible();
  await dlg.getByRole("button", { name: "Send request" }).click();
  await expect(v.getByTestId("request-done")).toContainText("Request received");
  await expect(v.getByTestId("request-done")).toContainText("email address you gave");
  await v.getByRole("button", { name: "Close" }).last().click();
  const again = await requestAccess(v, "SOC 2 readiness summary", email);
  await again.getByRole("button", { name: "Send request" }).click();
  await expect(v.getByTestId("request-done")).toBeVisible();
  const q = await (await request.get("/api/org/trust/requests", { headers: auth(ownerToken) })).json();
  expect(q.requests.filter((r: any) => r.requester_email === email)).toHaveLength(1);
});

test("TC-07 Editor: settings read-only, grants with expiry and copies the link", async ({ page }) => {
  await trustAdmin(page, editorEmail);
  await expect(page.getByTestId("trust-readonly")).toBeVisible();
  await expect(page.getByRole("button", { name: "Save", exact: true })).toHaveCount(0);
  await expect(page.getByLabel("Public address")).toBeDisabled();
  const row = requestRow(page, `jordan-${stamp}@bank.example`);
  await expect(row).toContainText("Example Bank Ltd");
  await expect(row).toContainText("SOC 2 readiness summary");
  await expect(row).toContainText("Not required");
  await expect(row).toContainText("Requested");
  await row.getByRole("button", { name: "Grant" }).click();
  const dlg = page.getByRole("dialog");
  await dlg.getByLabel("Expires on").fill(FUTURE);
  await dlg.getByRole("button", { name: "Grant access" }).click();
  await expect(page.getByRole("dialog")).toContainText("Email is off, so nothing was sent");
  await expect(page.getByRole("dialog")).toContainText(`Works until ${FUTURE}`);
  accessLink = await copiedLink(page);
  expect(accessLink).toMatch(new RegExp(`^/trust/${SLUG}/access/[A-Za-z0-9_-]{30,}$`));
  await chip(page, /^Granted/);
  await expect(requestRow(page, `jordan-${stamp}@bank.example`)).toContainText(`until ${FUTURE} · 0 downloads`);
});

test("TC-08 Anonymous downloads through the access link", async ({ browser, page }) => {
  const v = await visitor(browser);
  await v.goto(accessLink);
  await expect(v.getByTestId("access-title")).toHaveText("SOC 2 readiness summary");
  await expect(v.getByText(/PDF · v1\.0 · shared by Northwind Example/)).toBeVisible();
  await expect(v.getByTestId("access-expiry")).toHaveText(`Available until ${FUTURE}`);
  const dl = v.waitForEvent("download");
  await v.getByRole("button", { name: "Download" }).click();
  const file = await dl;
  expect(fs.readFileSync(await file.path()).subarray(0, 4).toString()).toBe("%PDF");
  await trustAdmin(page, ownerEmail);
  await chip(page, /^Granted/);
  // Not an exact "1": with Playwright tracing on, Chromium's trace recorder fetches the response
  // body a second time, which the server counts. Without tracing one click counts once.
  await expect(requestRow(page, `jordan-${stamp}@bank.example`)).toContainText(/· [1-9]\d* downloads?/);
});

test("TC-09 Super Admin revokes; the visitor's link stops working", async ({ page, browser }) => {
  await trustAdmin(page, ownerEmail);
  await chip(page, /^Granted/);
  page.once("dialog", (d) => d.accept());
  await requestRow(page, `jordan-${stamp}@bank.example`).getByRole("button", { name: "Revoke" }).click();
  await chip(page, /^Revoked/);
  await expect(requestRow(page, `jordan-${stamp}@bank.example`)).toContainText("Revoked");
  const v = await visitor(browser);
  await v.goto(accessLink);
  await expect(v.getByText("This link can’t be used")).toBeVisible();
  await expect(v.getByText("Access to this document has been withdrawn.")).toBeVisible();
});

test("TC-10 Super Admin rejects with a reason", async ({ page, browser }) => {
  const v = await visitor(browser);
  await v.goto(`/trust/${SLUG}`);
  const email = `riley-${stamp}@insure.example`;
  const dlg = await requestAccess(v, "Penetration test summary", email, "Riley Chen", "Example Insurance Co");
  await dlg.getByRole("button", { name: "Send request" }).click();
  await expect(v.getByTestId("request-done")).toBeVisible();
  await trustAdmin(page, ownerEmail);
  await requestRow(page, email).getByRole("button", { name: "Reject" }).click();
  const rj = page.getByRole("dialog");
  await expect(rj.getByRole("button", { name: "Reject" })).toBeDisabled();
  await rj.getByLabel("Reason").fill("Not a customer yet");
  await rj.getByRole("button", { name: "Reject" }).click();
  await chip(page, /^Rejected/);
  await expect(requestRow(page, email)).toContainText("Rejected");
  await expect(requestRow(page, email)).toContainText("Not a customer yet");
});

test("TC-11 Super Admin configures an NDA; visitor is told to sign first", async ({ page, browser }) => {
  await trustAdmin(page, ownerEmail);
  await page.getByLabel("NDA document").selectOption(docId["Mutual NDA"]);
  await expect(page.getByText("Visitors must sign this before a private document can be granted.")).toBeVisible();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("Saved.");

  const v = await visitor(browser);
  await v.goto(`/trust/${SLUG}`);
  await expect(v.getByTestId("private-doc").first()).toContainText("available on request after NDA");
  ndaRequestEmail = `sam-${stamp}@payments.example`;
  const dlg = await requestAccess(v, "SOC 2 readiness summary", ndaRequestEmail, "Sam Patel", "Example Payments Pvt Ltd");
  await expect(dlg.getByText("asks you to sign its NDA first")).toBeVisible();
  await dlg.getByRole("button", { name: "Continue to NDA" }).click();
  await expect(v.getByTestId("request-done")).toContainText("The team will send a signing link");

  await page.reload();
  const row = requestRow(page, ndaRequestEmail);
  await expect(row).toContainText("Not signed");
  await expect(row.getByRole("button", { name: "Grant" })).toBeDisabled();
  await expect(row.getByRole("button", { name: "Copy NDA link" })).toBeVisible();
});

test("TC-12 Editor copies the NDA link; visitor signs by typed name", async ({ page, browser }) => {
  await trustAdmin(page, editorEmail);
  await requestRow(page, ndaRequestEmail).getByRole("button", { name: "Copy NDA link" }).click();
  await expect(page.getByRole("dialog")).toContainText("NDA signing link");
  ndaLink = await copiedLink(page);
  expect(ndaLink).toMatch(/^\/sign\/[A-Za-z0-9_-]{30,}$/);
  await expect(requestRow(page, ndaRequestEmail)).toContainText("link sent");

  const v = await visitor(browser);
  await v.goto(ndaLink);
  await expect(v.getByText("· NDA signature")).toBeVisible();
  await expect(v.getByText(/^Northwind Example \d+ · non-disclosure agreement$/)).toBeVisible();
  await expect(v.getByRole("heading", { name: "Mutual NDA" }).first()).toBeVisible();
  await expect(v.getByText(`to be signed by ${ndaRequestEmail}`)).toContainText("on behalf of Example Payments Pvt Ltd");
  await expect(v.getByText("Sign this NDA to continue your request for")).toContainText("SOC 2 readiness summary");
  await expect(v.getByText("This is the mutual nda text.")).toBeVisible();
  await v.getByRole("checkbox").check();
  await v.getByPlaceholder("Type your full name to sign").fill("Sam Patel");
  await v.getByRole("button", { name: "Sign", exact: true }).click();
  await expect(v.getByTestId("nda-done")).toContainText("will now review your request for SOC 2 readiness summary");
  await v.goto(ndaLink);
  await expect(v.getByText("This link has already been used.")).toBeVisible();
});

test("TC-13 Editor grants after the NDA; visitor downloads", async ({ page, browser }) => {
  await trustAdmin(page, editorEmail);
  const row = requestRow(page, ndaRequestEmail);
  await expect(row).toContainText(/NDA signed\s*\d{1,2} [A-Z][a-z]{2}/);
  await row.getByRole("button", { name: "Grant" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Grant access" }).click();
  await expect(page.getByRole("dialog")).toContainText("Access granted");
  await expect(page.getByRole("dialog").getByText(/Works until/)).toHaveCount(0);
  accessLink2 = await copiedLink(page);
  const v = await visitor(browser);
  await v.goto(accessLink2);
  await expect(v.getByTestId("access-expiry")).toHaveText("Available until the organisation withdraws it");
  const dl = v.waitForEvent("download");
  await v.getByRole("button", { name: "Download" }).click();
  expect(fs.readFileSync(await (await dl).path()).subarray(0, 4).toString()).toBe("%PDF");
});

test("TC-14 An expired grant stops working", async ({ page, browser, request }) => {
  const q = await (await request.get("/api/org/trust/requests?status=GRANTED", { headers: auth(ownerToken) })).json();
  const row = q.requests.find((r: any) => r.requester_email === ndaRequestEmail);
  const out = execFileSync(path.join(REPO, ".venv", "bin", "python"), ["-c", [
    "import os",
    "from sqlalchemy import create_engine, text",
    "e = create_engine(os.environ['AR_DB'])",
    "with e.begin() as c:",
    "    c.execute(text(\"SELECT set_config('audit_rail.tenant_id', :t, true)\"), {'t': os.environ['AR_TID']})",
    "    n = c.execute(text(\"UPDATE trust_center_document_access SET expires_at='2020-01-01T23:59:59Z' \"",
    "                       \"WHERE id=:i AND status='GRANTED'\"), {'i': os.environ['AR_RID']}).rowcount",
    "print(n)",
  ].join("\n")], { env: { ...process.env, AR_DB: DB_URL, AR_TID: tenantId, AR_RID: row.id } }).toString().trim();
  expect(out).toBe("1");
  const v = await visitor(browser);
  await v.goto(accessLink2);
  await expect(v.getByText("This access link has expired. Request access again from the trust page.")).toBeVisible();
  await trustAdmin(page, ownerEmail);
  await chip(page, /^Granted/);
  const r = requestRow(page, ndaRequestEmail);
  await expect(r).toContainText("Expired");
  await expect(r.getByRole("button", { name: "Copy new link" })).toHaveCount(0);
  await expect(r.getByRole("button", { name: "Revoke" })).toBeVisible();
});

test("TC-15 Editor rotates a live link; the old one dies", async ({ page, browser }) => {
  rotateEmail = `morgan-${stamp}@retail.example`;
  const v = await visitor(browser);
  await v.goto(`/trust/${SLUG}`);
  const dlg = await requestAccess(v, "Penetration test summary", rotateEmail, "Morgan Diaz", "Example Retail Ltd");
  await dlg.getByRole("button", { name: "Continue to NDA" }).click();
  await expect(v.getByTestId("request-done")).toBeVisible();

  await trustAdmin(page, editorEmail);
  await requestRow(page, rotateEmail).getByRole("button", { name: "Copy NDA link" }).click();
  const sign = await copiedLink(page);
  await v.goto(sign);
  await v.getByRole("checkbox").check();
  await v.getByPlaceholder("Type your full name to sign").fill("Morgan Diaz");
  await v.getByRole("button", { name: "Sign", exact: true }).click();
  await expect(v.getByTestId("nda-done")).toBeVisible();

  await page.reload();
  await requestRow(page, rotateEmail).getByRole("button", { name: "Grant" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Grant access" }).click();
  const first = await copiedLink(page);
  await chip(page, /^Granted/);
  await requestRow(page, rotateEmail).getByRole("button", { name: "Copy new link" }).click();
  await expect(page.getByRole("dialog")).toContainText("New access link");
  const second = await copiedLink(page);
  expect(second).not.toBe(first);
  await v.goto(first);
  await expect(v.getByText("This access link is not valid.")).toBeVisible();
  await v.goto(second);
  await expect(v.getByTestId("access-title")).toHaveText("Penetration test summary");
});

test("TC-16 Viewer reads only; the API refuses changes", async ({ page, request }) => {
  await trustAdmin(page, viewerEmail);
  await expect(page.getByTestId("trust-readonly")).toBeVisible();
  await expect(page.getByRole("button", { name: "Save", exact: true })).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: /^Visibility of/ })).toHaveCount(0);
  await expect(page.getByTestId("trust-doc-row").filter({ hasText: "Information Security Policy" })).toContainText("Public");
  await chip(page, /^All/);
  await expect(page.getByTestId("trust-request-row").first()).toBeVisible();
  await expect(page.getByTestId("trust-request-row").getByRole("button")).toHaveCount(0);
  const put = await request.put("/api/org/trust", { headers: auth(viewerToken), data: { slug: SLUG } });
  expect(put.status()).toBe(403);
  const q = await (await request.get("/api/org/trust/requests", { headers: auth(viewerToken) })).json();
  const grant = await request.post(`/api/org/trust/requests/${q.requests[0].id}/grant`, {
    headers: auth(viewerToken), data: {} });
  expect(grant.status()).toBe(403);
});

test("TC-17 Admin edits and saves the page", async ({ page, browser }) => {
  await trustAdmin(page, adminEmail);
  await expect(page.getByTestId("trust-readonly")).toHaveCount(0);
  await page.getByLabel("Headline").fill("Trust at Northwind Example");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("Saved.");
  const v = await visitor(browser);
  await v.goto(`/trust/${SLUG}`);
  await expect(v.getByTestId("trust-headline")).toHaveText("Trust at Northwind Example");
});

test("TC-18 Another organisation's page never serves this one's documents; no ids leak", async ({ request, browser }) => {
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Other Owner", email: `other-${stamp}@example.com`, password: PASSWORD,
    organisation_name: `Other Example ${stamp}`, gst_number: null } });
  expect(s.status()).toBe(201);
  const other = (await s.json()).access_token;
  const p = await request.post("/api/people", { headers: auth(other),
    data: { full_name: "Other Doc Owner", email: `otherdoc-${stamp}@example.com` } });
  const did = await publishDoc(request, other, (await p.json()).id, "Other Public Policy");
  expect((await request.patch(`/api/documents/${did}`, { headers: auth(other),
    data: { trust_visibility: "PUBLIC" } })).status()).toBe(200);
  expect((await request.put("/api/org/trust", { headers: auth(other), data: {
    slug: SLUG2, is_published: true } })).status()).toBe(200);

  const mine = await request.get(`/api/trust/${SLUG}`);
  const raw = await mine.text();
  expect(raw).not.toMatch(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/);
  expect(raw).not.toContain(tenantId);
  const page1 = JSON.parse(raw);
  const v = await visitor(browser);
  await v.goto(`/trust/${SLUG2}`);
  await expect(v.getByTestId("public-doc")).toHaveCount(1);
  await expect(v.getByTestId("public-doc")).toContainText("Other Public Policy");
  await expect(v.getByText("Information Security Policy")).toHaveCount(0);
  const privRef = page1.private_documents[0].ref, pubRef = page1.public_documents[0].ref;
  expect((await request.get(`/api/trust/${SLUG2}/documents/${pubRef}/download`)).status()).toBe(404);
  expect((await request.post(`/api/trust/${SLUG2}/requests`, { data: {
    document_ref: privRef, name: "x", email: `x-${stamp}@bank.example` } })).status()).toBe(404);
});

test("TC-19 The request endpoint is rate limited", async ({ request }) => {
  const page1 = await (await request.get(`/api/trust/${SLUG}`)).json();
  const ref = page1.private_documents[0].ref;
  let status = 0, retry = "";
  for (let i = 0; i < 15 && status !== 429; i++) {
    const r = await request.post(`/api/trust/${SLUG}/requests`, { data: {
      document_ref: ref, name: "Flood", email: `flood${i}-${stamp}@bank.example` } });
    status = r.status();
    if (status === 429) {
      retry = r.headers()["retry-after"] ?? "";
      expect((await r.json()).detail).toBe("Too many requests — please try again later.");
    } else expect(status).toBe(202);
  }
  expect(status).toBe(429);
  expect(Number(retry)).toBeGreaterThan(0);
});

test("TC-20 Migration 33 refuses the app role; its objects are in place", async ({ request }) => {
  const out = execFileSync(path.join(REPO, ".venv", "bin", "python"), ["-c", [
    "import os, sys",
    "sys.path.insert(0, os.path.join(os.environ['AR_REPO'], 'scripts'))",
    "from _db import split_sql",
    "from sqlalchemy import create_engine, text",
    "e = create_engine(os.environ['AR_DB'])",
    "mig = open(os.path.join(os.environ['AR_REPO'], 'db', 'migrations', '33-trust-center.sql')).read()",
    "refused = False",
    "with e.connect() as c:",
    "    try:",
    "        c.execute(text(split_sql(mig)[0]))",
    "    except Exception as ex:",
    "        refused = 'schema owner' in str(ex)",
    "with e.connect() as c:",
    "    cons = sorted(c.execute(text(\"SELECT conname FROM pg_constraint WHERE conname LIKE 'tcda_grant%'\")).scalars())",
    "    trig = c.execute(text(\"SELECT count(*) FROM pg_trigger WHERE tgname='trg_tcda_nda_gate'\")).scalar()",
    "    fns = c.execute(text(\"SELECT count(*) FROM pg_proc WHERE proname IN ('trust_center_tenant','trust_access_tenant')\")).scalar()",
    "print(refused, ','.join(cons), trig, fns)",
  ].join("\n")], { env: { ...process.env, AR_DB: DB_URL, AR_REPO: REPO } }).toString().trim();
  expect(out).toBe("True tcda_grant_needs_ts 1 2");
  expect((await request.get("/api/")).status()).toBeLessThan(500);
});

test("TC-21 Without TRUST_LINK_SECRET the settings page says publishing is unavailable", async ({ page }) => {
  // The webServer runs WITH the secret (as production must), so the server's "blocked" answers
  // are stood in for here; tests/test_trust_center.py checks the server side for real.
  const blocked = "This server cannot publish a trust page yet: TRUST_LINK_SECRET must be set " +
    "(at least 32 random characters, not a placeholder and not the JWT secret). Ask whoever runs " +
    "the server to set it and restart the API; until then the page can be saved but not published.";
  await page.route("**/api/org/trust", async (route) => {
    if (route.request().method() === "PUT") {
      const sent = route.request().postDataJSON();
      if (sent.is_published)
        return route.fulfill({ status: 409, contentType: "application/json", body: JSON.stringify({ detail: blocked }) });
      return route.continue();
    }
    // React dev mode fetches twice and drops one; a dropped request must not fail the test.
    try {
      const real = await route.fetch();
      const body = await real.json();
      await route.fulfill({ response: real, json: { ...body, is_published: false, publish_blocked: blocked } });
    } catch { /* request abandoned by the page */ }
  });
  await trustAdmin(page, ownerEmail);
  const banner = page.getByTestId("trust-secret-missing");
  await expect(banner).toContainText("Publishing is unavailable.");
  await expect(banner).toContainText("TRUST_LINK_SECRET must be set");
  const toggle = page.getByRole("switch", { name: "Published" });
  await expect(toggle).not.toBeChecked();
  await expect(toggle).toBeDisabled();
  // Saving the rest of the page still works while unpublished.
  await page.getByLabel("Headline").fill("Trust at Northwind Example");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("Saved.");
});
