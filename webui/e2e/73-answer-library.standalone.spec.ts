import { test, expect, APIRequestContext, Page } from "@playwright/test";

/**
 * #28 — questionnaire answer library, end to end in a real browser. One test per manual case in
 * docs/testcases/28.md (TC-01 … TC-15; TC-16 is the psql migration check).
 *
 * Self-contained: signs up its own organisation, gives it an Editor, a Viewer and an
 * "Audits only" login (a custom role without the answer_library module), imports a three-question
 * checklist, uploads one evidence file and opens two audits. Nothing depends on seeded data.
 */

const PASSWORD = "Passw0rdOne";
const TEMP = "Temp1234x";
const stamp = Date.now();
const Q1 = "Is customer data encrypted at rest using industry-standard algorithms?";
const Q2 = "How often is a penetration test performed on externally facing systems?";
const Q3 = "Is multi-factor authentication enforced for administrator access?";
const Q3_CLOSE = "Is multi-factor authentication enforced for all administrator access?";
const EV_TITLE = `Encryption standard v3 ${stamp}`;
const COMMENT = "AES-256 on all volumes, keys rotated yearly.";

const auth = (t: string) => ({ Authorization: `Bearer ${t}` });

let ownerToken = "", editorToken = "", viewerToken = "", auditsOnlyToken = "";
let ownerEmail = "", editorEmail = "", viewerEmail = "", auditsOnlyEmail = "";
let auditA = "", auditB = "";
const qid: Record<string, string> = {};
let encryptionId = "", mfaId = "";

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

async function uiLogin(page: Page, email: string) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });
}

async function openQuestion(page: Page, aid: string, text: string) {
  await page.goto(`/audits/${aid}`);
  await page.locator("tr", { hasText: text }).first().click();
  const drawer = page.getByRole("dialog");
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("Your answer")).toBeVisible();
  return drawer;
}

async function response(request: APIRequestContext, aid: string, q: string) {
  const r = await request.get(`/api/assessments/${aid}/responses/${qid[q]}`, { headers: auth(ownerToken) });
  expect(r.status()).toBe(200);
  return (await r.json());
}

function libraryRow(page: Page, title: string) {
  return page.getByTestId("library-row").filter({ hasText: title });
}

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => {
  ownerEmail = `owner-${stamp}@example.com`;
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Library Owner", email: ownerEmail, password: PASSWORD,
    organisation_name: `Library Org ${stamp}`, gst_number: null } });
  expect(s.status(), await s.text()).toBe(201);
  ownerToken = (await s.json()).access_token;

  const roles = await request.get("/api/roles", { headers: auth(ownerToken) });
  const roleIds: Record<string, string> = Object.fromEntries((await roles.json()).map((r: any) => [r.name, r.id]));
  const custom = await request.post("/api/roles", { headers: auth(ownerToken), data: {
    name: "Audits only", permissions: ["dashboard.view", "audits.view", "audits.edit", "evidence.view"] } });
  expect(custom.status(), await custom.text()).toBe(201);

  ({ email: editorEmail, token: editorToken } = await makeUser(request, roleIds["Editor"], "editor"));
  ({ email: viewerEmail, token: viewerToken } = await makeUser(request, roleIds["Viewer"], "viewer"));
  ({ email: auditsOnlyEmail, token: auditsOnlyToken } = await makeUser(request, (await custom.json()).id, "auditsonly"));

  const ev = await request.post("/api/evidence", { headers: auth(ownerToken), multipart: {
    title: EV_TITLE, evidence_type: "report",
    file: { name: "encryption-standard.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.4 test") } } });
  expect(ev.status(), await ev.text()).toBe(201);

  const rows = [
    { number: "1", section: "Security", text: Q1 },
    { number: "2", section: "Security", text: Q2 },
    { number: "3", section: "Security", text: Q3 },
  ];
  const imp = await request.post("/api/templates/import", { headers: auth(ownerToken), multipart: {
    bank_name: "Harbor Trust Bank", title: `Vendor questionnaire ${stamp}`, rows: JSON.stringify(rows),
    file: { name: "checklist.xlsx", mimeType: "application/octet-stream", buffer: Buffer.from("x") } } });
  expect(imp.status(), await imp.text()).toBe(201);
  const tpl = (await imp.json()).template_id;
  for (const [title, set] of [["Audit A", (id: string) => (auditA = id)], ["Audit B", (id: string) => (auditB = id)]] as const) {
    const a = await request.post("/api/assessments", { headers: auth(ownerToken), data: { template_id: tpl, title: `${title} ${stamp}` } });
    expect(a.status(), await a.text()).toBe(201);
    set((await a.json()).id);
  }
  const grid = await (await request.get(`/api/assessments/${auditA}/questions`, { headers: auth(ownerToken) })).json();
  for (const g of grid) qid[g.number] = g.question_id;
});

/** #80: Answer library is a tab of Audits, no longer a sidebar entry of its own. */
async function openLibrary(page: Page) {
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Audits", exact: true }).click();
  await page.getByRole("tablist", { name: "Audits" }).getByRole("tab", { name: "Answer library" }).click();
}

test("TC-01 Editor: Answer library tab under Audits and the empty library page", async ({ page }) => {
  await uiLogin(page, editorEmail);
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: /Answer library/ })).toHaveCount(0);
  await openLibrary(page);
  await expect(page).toHaveURL(/\/answer-library$/);
  await expect(page.getByRole("tab", { name: "Answer library" })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("tab", { name: "Answer library" })).not.toContainText("New");
  await expect(page.getByRole("heading", { name: "Answer library" })).toBeVisible();
  await expect(page.getByTestId("library-new")).toBeVisible();
  await expect(page.getByLabel("Search answer library")).toBeVisible();
  for (const f of ["ALL", "APPROVED", "DRAFT", "RETIRED"]) await expect(page.getByTestId(`library-filter-${f}`)).toContainText("0");
  await expect(page.getByText("No library entries yet. Save an answer from an audit, or create one here.")).toBeVisible();
  await expect(page.getByTestId("library-view-only")).toHaveCount(0);
});

test("TC-02 Editor: create a draft with a control and an evidence link", async ({ page }) => {
  await uiLogin(page, editorEmail);
  await page.goto("/answer-library");
  await page.getByTestId("library-new").click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("Title").fill("Encryption at rest");
  await modal.getByLabel("Question").fill(Q1);
  await modal.getByRole("button", { name: "Yes", exact: true }).click();
  await modal.getByLabel("Answer text").fill(COMMENT);
  await modal.getByRole("button", { name: "Add control" }).click();
  const picker = modal.getByPlaceholder(/search/i).first();
  await picker.fill("crypt");
  await modal.locator("button", { hasText: /crypt/i }).first().click();
  await modal.getByLabel("Evidence to link").selectOption({ label: EV_TITLE });
  await modal.getByRole("button", { name: "Add", exact: true }).click();
  await expect(modal.getByText(EV_TITLE)).toBeVisible();
  await modal.getByRole("button", { name: "Create draft" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);

  const row = libraryRow(page, "Encryption at rest");
  await expect(row).toHaveAttribute("data-status", "DRAFT");
  await expect(row).toContainText("YES");
  await expect(row).toContainText("AES-256 on all volumes");
  await expect(row).toContainText("Needs approval");
  await expect(row).toContainText("1 linked");
  await expect(row.locator("span.font-mono")).toHaveCount(1);
  await expect(page.getByTestId("library-filter-DRAFT")).toContainText("1");
  const list = await (await page.request.get("/api/answer-library", { headers: auth(editorToken) })).json();
  encryptionId = list.find((e: any) => e.title === "Encryption at rest").id;
});

test("TC-03 Editor: approves their own draft", async ({ page }) => {
  await uiLogin(page, editorEmail);
  await page.goto("/answer-library");
  await libraryRow(page, "Encryption at rest").click();
  const modal = page.getByRole("dialog");
  await expect(modal.getByText("Draft: approve it before it can be applied.")).toBeVisible();
  await modal.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  const row = libraryRow(page, "Encryption at rest");
  await expect(row).toHaveAttribute("data-status", "APPROVED");
  await expect(row).toContainText("Approved by Editor Person");
});

test("TC-04 Editor: editing an approved entry sends it back to draft; re-approve", async ({ page }) => {
  await uiLogin(page, editorEmail);
  await page.goto("/answer-library");
  await libraryRow(page, "Encryption at rest").click();
  let modal = page.getByRole("dialog");
  await expect(modal.getByText(/Saving any change sends it back to draft/)).toBeVisible();
  await modal.getByLabel("Answer text").fill(`${COMMENT} Reviewed 2026.`);
  await modal.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(libraryRow(page, "Encryption at rest")).toHaveAttribute("data-status", "DRAFT");
  await expect(libraryRow(page, "Encryption at rest")).toContainText("Needs approval");
  await libraryRow(page, "Encryption at rest").click();
  modal = page.getByRole("dialog");
  await modal.getByRole("button", { name: "Approve" }).click();
  await expect(libraryRow(page, "Encryption at rest")).toHaveAttribute("data-status", "APPROVED");
});

test("TC-05 Editor: save an answered question to the library from the workspace", async ({ page }) => {
  await uiLogin(page, editorEmail);
  const drawer = await openQuestion(page, auditA, Q2);
  await expect(drawer.getByRole("button", { name: "Save to library" })).toHaveCount(0); // nothing answered yet
  await drawer.getByRole("button", { name: "Partial", exact: true }).click();
  await drawer.getByPlaceholder("Comment / how you meet this control…").fill("External test yearly.");
  await drawer.getByRole("button", { name: "Save answer" }).click();
  await drawer.getByRole("button", { name: "Save to library" }).click();
  await expect(drawer.getByText("Saved to the answer library as a draft. Approve it there before it is suggested.")).toBeVisible();

  await page.goto("/answer-library");
  const row = libraryRow(page, Q2);
  await expect(row).toHaveAttribute("data-status", "DRAFT");
  await expect(row).toContainText("PARTIAL");
  await row.click();
  const modal = page.getByRole("dialog");
  await expect(modal.getByLabel("Answer text")).toHaveValue("External test yearly.");
  await expect(modal.getByTestId("library-source")).toContainText(`saved from audit Audit A ${stamp}, question 2, by Editor Person`);
});

test("TC-06 Editor: exact-wording suggestion on another audit; drafts are not suggested", async ({ page }) => {
  await uiLogin(page, editorEmail);
  let drawer = await openQuestion(page, auditB, Q1);
  const sg = drawer.getByTestId("library-suggestion");
  await expect(drawer.getByText("Suggested answers")).toBeVisible();
  await expect(sg).toHaveCount(1);
  await expect(sg).toContainText("Encryption at rest");
  await expect(sg).toContainText("Exact question match");
  await expect(sg).toContainText("links 1 evidence file");
  await page.keyboard.press("Escape");
  drawer = await openQuestion(page, auditB, Q2);   // its library entry is still a draft
  await expect(drawer.getByTestId("library-suggestions")).toHaveCount(0);
});

test("TC-07 Editor: close re-wording is suggested as a close match", async ({ page, request }) => {
  const r = await request.post("/api/answer-library", { headers: auth(editorToken), data: {
    title: "MFA for admins", question_text: Q3_CLOSE, response_value: "yes", answer_text: "Enforced via SSO." } });
  expect(r.status()).toBe(201);
  mfaId = (await r.json()).id;
  expect((await request.post(`/api/answer-library/${mfaId}/approve`, { headers: auth(editorToken) })).status()).toBe(200);
  await uiLogin(page, editorEmail);
  const drawer = await openQuestion(page, auditB, Q3);
  const sg = drawer.getByTestId("library-suggestion").filter({ hasText: "MFA for admins" });
  await expect(sg).toContainText(/Close match \(\d+%\)/);
});

test("TC-08 Editor: Apply overwrites the answer with no prompt and touches one question only", async ({ page, request }) => {
  let prompted = false;
  page.on("dialog", (d) => { prompted = true; void d.dismiss(); });
  await uiLogin(page, editorEmail);
  const drawer = await openQuestion(page, auditB, Q1);
  await drawer.getByRole("button", { name: "No", exact: true }).click();
  await drawer.getByPlaceholder("Comment / how you meet this control…").fill("draft");
  await drawer.getByRole("button", { name: "Save answer" }).click();
  await expect(drawer.getByText("answered", { exact: true })).toBeVisible();
  const q2Before = await response(request, auditB, "2");
  const q3Before = await response(request, auditB, "3");

  await drawer.getByTestId("library-suggestion").filter({ hasText: "Encryption at rest" })
    .getByRole("button", { name: "Apply" }).click();
  await expect(drawer.getByText("Library answer applied to this question.")).toBeVisible();
  expect(prompted).toBe(false);
  await expect(drawer.getByPlaceholder("Comment / how you meet this control…")).toHaveValue(`${COMMENT} Reviewed 2026.`);
  await expect(drawer.getByTestId("library-provenance")).toContainText("From library: Encryption at rest");
  await expect(drawer.getByTestId("library-provenance")).toContainText("applied by Editor Person");
  await expect(drawer.getByText(/linked by library/)).toBeVisible();
  await expect(drawer.getByTestId("library-suggestion").filter({ hasText: "Encryption at rest" })).toHaveCount(0);

  const q1 = await response(request, auditB, "1");
  expect(q1.response.response_value).toBe("yes");
  expect(q1.response.answer_library_entry_id).toBe(encryptionId);
  expect(await response(request, auditB, "2")).toEqual(q2Before);
  expect(await response(request, auditB, "3")).toEqual(q3Before);
});

test("TC-09 Editor: editing the library entry does not rewrite the applied answer", async ({ page }) => {
  await uiLogin(page, editorEmail);
  await page.goto("/answer-library");
  await libraryRow(page, "Encryption at rest").click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("Answer text").fill("Completely new wording.");
  await modal.getByRole("button", { name: "Save changes" }).click();
  await expect(libraryRow(page, "Encryption at rest")).toHaveAttribute("data-status", "DRAFT");
  const drawer = await openQuestion(page, auditB, Q1);
  await expect(drawer.getByPlaceholder("Comment / how you meet this control…")).toHaveValue(`${COMMENT} Reviewed 2026.`);
  await expect(drawer.getByTestId("library-suggestion").filter({ hasText: "Encryption at rest" })).toHaveCount(0);
});

test("TC-10 Editor: retire an entry; it is dimmed and read-only", async ({ page }) => {
  await uiLogin(page, editorEmail);
  await page.goto("/answer-library");
  await libraryRow(page, "MFA for admins").click();
  page.once("dialog", (d) => void d.accept());
  await page.getByRole("dialog").getByRole("button", { name: "Retire" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  const row = libraryRow(page, "MFA for admins");
  await expect(row).toHaveAttribute("data-status", "RETIRED");
  await expect(row).toHaveClass(/opacity-60/);
  await expect(row).toContainText("Retired");
  await row.click();
  const modal = page.getByRole("dialog");
  await expect(modal.getByText("This answer is retired and read-only.")).toBeVisible();
  for (const name of ["Save changes", "Approve", "Retire"]) await expect(modal.getByRole("button", { name })).toHaveCount(0);
  await expect(modal.getByLabel("Title")).toHaveAttribute("readonly", "");
});

test("TC-11 Viewer: library is read-only and the workspace offers no library actions", async ({ page, request }) => {
  // an approved entry for the Viewer to look at
  expect((await request.post(`/api/answer-library/${encryptionId}/approve`, { headers: auth(editorToken) })).status()).toBe(200);
  await uiLogin(page, viewerEmail);
  await openLibrary(page);
  await expect(page.getByTestId("library-view-only")).toContainText("View only. You can read approved answers");
  await expect(page.getByTestId("library-new")).toHaveCount(0);
  await libraryRow(page, "Encryption at rest").click();
  const modal = page.getByRole("dialog");
  await expect(modal.getByTestId("library-modal-readonly")).toContainText("You do not have permission to edit the answer library.");
  for (const name of ["Save changes", "Approve", "Retire", "Add control"]) await expect(modal.getByRole("button", { name })).toHaveCount(0);
  await expect(modal.getByLabel("Answer text")).toHaveAttribute("readonly", "");
  await page.keyboard.press("Escape");

  const drawer = await openQuestion(page, auditB, Q3);
  await expect(drawer.getByText("Read-only — you don't have permission to answer audit points.")).toBeVisible();
  await expect(drawer.getByTestId("library-suggestions")).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Apply" })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Save to library" })).toHaveCount(0);
});

test("TC-12 Viewer: the API refuses every library write with 403", async ({ request }) => {
  const h = auth(viewerToken);
  expect((await request.get("/api/answer-library", { headers: h })).status()).toBe(200);
  expect((await request.get(`/api/answer-library/suggest?question=${encodeURIComponent(Q1)}`, { headers: h })).status()).toBe(200);
  const writes = [
    request.post("/api/answer-library", { headers: h, data: { title: "x", question_text: "q", response_value: "yes" } }),
    request.patch(`/api/answer-library/${encryptionId}`, { headers: h, data: { title: "x" } }),
    request.post(`/api/answer-library/${encryptionId}/approve`, { headers: h }),
    request.post(`/api/answer-library/${encryptionId}/retire`, { headers: h }),
    request.post(`/api/assessments/${auditB}/responses/${qid["3"]}/apply-library`, { headers: h, data: { entry_id: encryptionId } }),
    request.post(`/api/assessments/${auditA}/responses/${qid["2"]}/save-to-library`, { headers: h }),
  ];
  for (const r of await Promise.all(writes)) expect(r.status(), await r.text()).toBe(403);
});

test("TC-13 Audits-only role: no library tab, Not allowed by URL, no workspace library actions, API 403", async ({ page, request }) => {
  await uiLogin(page, auditsOnlyEmail);
  await page.getByRole("link", { name: "Audits", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Audits", exact: true })).toBeVisible();
  // One permitted tab is no tab bar at all.
  await expect(page.getByRole("tab", { name: "Answer library" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: /Answer library/ })).toHaveCount(0);
  await page.goto("/answer-library");
  await expect(page.getByTestId("not-allowed")).toBeVisible();
  const drawer = await openQuestion(page, auditB, Q2);
  await expect(drawer.getByRole("button", { name: "Save answer" })).toBeVisible();   // can still answer
  await expect(drawer.getByTestId("library-suggestions")).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Save to library" })).toHaveCount(0);
  const h = auth(auditsOnlyToken);
  expect((await request.get("/api/answer-library", { headers: h })).status()).toBe(403);
  expect((await request.get(`/api/answer-library/suggest?question=x`, { headers: h })).status()).toBe(403);
  expect((await request.post(`/api/assessments/${auditB}/responses/${qid["2"]}/apply-library`,
    { headers: h, data: { entry_id: encryptionId } })).status()).toBe(403);
});

test("TC-14 Super Admin: the Roles matrix has the Answer library module", async ({ page }) => {
  await uiLogin(page, ownerEmail);
  await page.goto("/roles");
  for (const [role, view, edit] of [["Editor", true, true], ["Viewer", true, false]] as const) {
    await page.locator("tr", { hasText: role }).getByRole("button", { name: "View" }).click();
    const modal = page.getByRole("dialog");
    await expect(modal.getByLabel("Answer library View")).toBeChecked({ checked: view });
    await expect(modal.getByLabel("Answer library Edit")).toBeChecked({ checked: edit });
    await page.keyboard.press("Escape");
  }
  await page.locator("tr", { hasText: "Audits only" }).getByRole("button", { name: "Edit" }).click();
  await expect(page.getByRole("dialog").getByLabel("Answer library View")).toBeEnabled();
  await expect(page.getByRole("dialog").getByLabel("Answer library View")).not.toBeChecked();
});

test("TC-15 Another organisation never sees this library", async ({ request }) => {
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Other Owner", email: `other-${stamp}@example.com`, password: PASSWORD,
    organisation_name: `Other Org ${stamp}`, gst_number: null } });
  expect(s.status()).toBe(201);
  const h = auth((await s.json()).access_token);
  expect(await (await request.get("/api/answer-library", { headers: h })).json()).toEqual([]);
  expect(await (await request.get(`/api/answer-library/suggest?question=${encodeURIComponent(Q1)}`, { headers: h })).json()).toEqual([]);
  expect((await request.get(`/api/answer-library/${encryptionId}`, { headers: h })).status()).toBe(404);
});
