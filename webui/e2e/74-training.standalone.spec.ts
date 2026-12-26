import { test, expect, APIRequestContext, Page } from "@playwright/test";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * #31 — Training and security awareness, end to end in a real browser. One test per UI case in
 * docs/testcases/31.md (TC-31-01 … TC-31-22); TC-31-23 … 27 are database/mail cases covered by
 * tests/test_training.py.
 *
 * Self-contained: signs up its own organisation and gives it an Admin, an Editor, a Viewer, a
 * manager and an assignee (both Viewers, linked to people), and a login whose custom role has no
 * training permission. A second organisation checks isolation. Nothing depends on seeded data.
 *
 * TC-31-15 needs the overdue pass. The browser cannot trigger it and E2E hooks stay off, so the
 * spec runs `run_maintenance()` once, as a separate process against E2E_DATABASE_URL — the same
 * code the scheduler runs, with mail forced off.
 */

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..", "..");
const PASSWORD = "Passw0rdOne";
const TEMP = "Temp1234x";
const stamp = Date.now();
const auth = (t: string) => ({ Authorization: `Bearer ${t}` });

const day = (offset: number) => {
  const d = new Date();
  d.setDate(d.getDate() + offset);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
};
const addMonths = (iso: string, n: number) => {
  const [y, m, d] = iso.split("-").map(Number);
  const total = m - 1 + n;
  const yy = y + Math.floor(total / 12), mm = (total % 12) + 1;
  const last = new Date(yy, mm, 0).getDate();
  return `${yy}-${String(mm).padStart(2, "0")}-${String(Math.min(d, last)).padStart(2, "0")}`;
};
/** "28 Nov 2026", as fmtDay renders it. */
const human = (iso: string) => new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-GB",
  { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

const PHISH = `Phishing refresher ${stamp}`;
const DPB = `Data protection basics ${stamp}`;
const SA = `Security awareness ${stamp}`;
const ALL = `Everyone course ${stamp}`;
const LATE = `Late course ${stamp}`;
const UNUSED = `Unused course ${stamp}`;
const PDF = Buffer.from("%PDF-1.4\n% training course\n");

type U = { email: string; token: string; personId: string };
const u: Record<string, U> = {};
let ownerToken = "", ownerEmail = "", org2Token = "";
const person: Record<string, string> = {};
let existingEvidenceTitle = "";

async function apiLogin(request: APIRequestContext, email: string, password: string) {
  const r = await request.post("/api/auth/login", { data: { email, password } });
  expect(r.status(), await r.text()).toBe(200);
  return (await r.json()).access_token as string;
}

async function newPerson(request: APIRequestContext, token: string, name: string, extra: object = {}) {
  const r = await request.post("/api/people", { headers: auth(token), data: {
    full_name: name, email: `${name.toLowerCase().replace(/ /g, ".")}-${stamp}@example.com`, ...extra } });
  expect(r.status(), await r.text()).toBe(201);
  return (await r.json()).id as string;
}

async function makeUser(request: APIRequestContext, roleId: string, name: string, extra: object = {}) {
  const pid = await newPerson(request, ownerToken, name, extra);
  const email = `${name.toLowerCase().replace(/ /g, ".")}-${stamp}@example.com`;
  const inv = await request.post(`/api/people/${pid}/invite`, { headers: auth(ownerToken),
    data: { role_id: roleId, password: TEMP } });
  expect(inv.status(), await inv.text()).toBe(201);
  const t = await apiLogin(request, email, TEMP);
  const c = await request.post("/api/auth/change-password", { headers: auth(t),
    data: { current_password: TEMP, new_password: PASSWORD } });
  expect(c.status(), await c.text()).toBe(200);
  return { email, token: await apiLogin(request, email, PASSWORD), personId: pid };
}

async function uiLogin(page: Page, email: string) {
  await page.goto("/login");
  await page.evaluate(() => localStorage.clear());       // sign the previous role out
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });
}

async function trainingId(request: APIRequestContext, title: string) {
  const r = await request.get("/api/trainings", { headers: auth(ownerToken) });
  const row = (await r.json()).find((t: any) => t.title === title);
  expect(row, `training ${title}`).toBeTruthy();
  return row.id as string;
}

async function assignmentsFor(request: APIRequestContext, title: string) {
  const id = await trainingId(request, title);
  const r = await request.get(`/api/training-assignments?training_id=${id}`, { headers: auth(ownerToken) });
  return (await r.json()) as any[];
}

async function assignmentId(request: APIRequestContext, title: string, who: string, status?: string) {
  const rows = (await assignmentsFor(request, title)).filter((a) => a.full_name === who && (!status || a.status === status));
  expect(rows.length, `${who} / ${title}`).toBeGreaterThan(0);
  return rows[0].id as string;
}

const row = (page: Page, title: string) => page.getByTestId("training-row").filter({ hasText: title });
const aRow = (page: Page, who: string, title: string) =>
  page.locator(`[data-testid="assignment-row"][data-person="${who}"][data-training="${title}"]`);

async function openTraining(page: Page, title: string) {
  await page.goto("/training");
  await row(page, title).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByRole("heading", { name: title })).toBeVisible();
  return drawer;
}

function runMaintenance() {
  const db = process.env.E2E_DATABASE_URL;
  if (!db) throw new Error("E2E_DATABASE_URL is required for TC-31-15 (the overdue pass)");
  execFileSync(path.join(REPO, ".venv/bin/python"),
    ["-c", "from api.core.database import reflect_schema; reflect_schema(); from api.domain.tasks_engine import run_maintenance; run_maintenance()"],
    { cwd: REPO, env: { ...process.env, DATABASE_URL: db, SMTP_HOST: "", SCHEDULER_ENABLED: "false",
                        JWT_SECRET: process.env.E2E_JWT_SECRET ?? "e2e-secret-not-for-production-use-only-32b" },
      stdio: "pipe" });
}

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => {
  ownerEmail = `owner-${stamp}@example.com`;
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Training Owner", email: ownerEmail, password: PASSWORD,
    organisation_name: `Training Org ${stamp}`, gst_number: null } });
  expect(s.status(), await s.text()).toBe(201);
  ownerToken = (await s.json()).access_token;

  const roles = await request.get("/api/roles", { headers: auth(ownerToken) });
  const roleIds: Record<string, string> = Object.fromEntries((await roles.json()).map((r: any) => [r.name, r.id]));
  const custom = await request.post("/api/roles", { headers: auth(ownerToken), data: {
    name: "Dashboard only", permissions: ["dashboard.view"] } });
  expect(custom.status(), await custom.text()).toBe(201);

  u.admin = await makeUser(request, roleIds["Admin"], "Ada Admin");
  u.editor = await makeUser(request, roleIds["Editor"], "Eddie Editor");
  u.viewer = await makeUser(request, roleIds["Viewer"], "Val Viewer");
  u.manager = await makeUser(request, roleIds["Viewer"], "Morgan Manager", { department: "Ops" });
  u.assignee = await makeUser(request, roleIds["Viewer"], "Riley Report",
    { department: "Ops", manager_id: u.manager.personId });
  u.noperm = await makeUser(request, (await custom.json()).id, "Nadia Noperm", { department: "Finance" });
  person.pat = await newPerson(request, ownerToken, "Pat Nologin", { department: "Ops", manager_id: u.manager.personId });
  person.ivan = await newPerson(request, ownerToken, "Ivan Inactive", { department: "Ops" });
  person.oscar = await newPerson(request, ownerToken, "Oscar Other", { department: "Finance" });
  const off = await request.patch(`/api/people/${person.ivan}`, { headers: auth(ownerToken), data: { state: "INACTIVE" } });
  expect(off.status()).toBe(200);

  existingEvidenceTitle = `Awareness certificate ${stamp}`;
  const ev = await request.post("/api/evidence", { headers: auth(ownerToken), multipart: {
    title: existingEvidenceTitle, evidence_type: "Certificate",
    file: { name: "awareness.pdf", mimeType: "application/pdf", buffer: PDF } } });
  expect(ev.status(), await ev.text()).toBe(201);

  const s2 = await request.post("/api/auth/signup", { data: {
    full_name: "Other Owner", email: `owner2-${stamp}@example.com`, password: PASSWORD,
    organisation_name: `Other Org ${stamp}`, gst_number: null } });
  expect(s2.status(), await s2.text()).toBe(201);
  org2Token = (await s2.json()).access_token;
});

/** #80: People, Training and Access reviews live in the People & Access group, which folds. */
async function peopleGroup(page: Page) {
  const nav = page.getByRole("navigation", { name: "Main" });
  const header = nav.getByRole("button", { name: "People & Access section", exact: true });
  if ((await header.getAttribute("aria-expanded")) === "false") await header.click();
  return nav;
}

test("TC-31-01 Training sits under People & Access, after People, for every role", async ({ page }) => {
  for (const email of [ownerEmail, u.admin.email, u.editor.email, u.viewer.email]) {
    await uiLogin(page, email);
    const nav = await peopleGroup(page);
    const labels = (await nav.locator('[data-nav-group="people"] a').allInnerTexts()).map((s) => s.trim());
    const i = labels.indexOf("People");
    expect(i, email).toBeGreaterThan(-1);
    expect(labels[i + 1]).toBe("Training");
    await nav.getByRole("link", { name: "Training", exact: true }).click();
    await expect(page.getByTestId("training-tab-catalogue")).toBeVisible();
  }
  // no training permission, but linked to a person: the entry shows, with My training only
  await uiLogin(page, u.noperm.email);
  await (await peopleGroup(page)).getByRole("link", { name: "Training", exact: true }).click();
  await expect(page.getByTestId("training-tab-mine")).toBeVisible();
  await expect(page.getByTestId("training-tab-catalogue")).toHaveCount(0);
  await expect(page.getByTestId("training-tab-assignments")).toHaveCount(0);
});

test("TC-31-02 Editor creates a recurring training with a link", async ({ page }) => {
  await uiLogin(page, u.editor.email);
  await page.goto("/training");
  await expect(page.getByTestId("training-kpi-active-trainings")).toHaveText(/^\d+$/);
  const before = Number(await page.getByTestId("training-kpi-active-trainings").innerText());
  await page.getByTestId("training-new").click();
  const m = page.getByRole("dialog");
  await m.getByLabel("Title").fill(PHISH);
  await m.getByLabel("Repeat every (months)").fill("6");
  await m.getByLabel("Owner").selectOption({ label: "Morgan Manager" });
  await m.getByLabel("Course link").fill("https://learn.example.invalid/phish");
  await m.getByTestId("training-save").click();
  const r = row(page, PHISH);
  await expect(r).toContainText("Every 6 months");
  await expect(r).toContainText("Link");
  await expect(r.getByTestId("training-completed")).toHaveText("0/0");
  await expect(r).toContainText("none");
  await expect(r).toContainText("active");
  await expect(page.getByTestId("training-kpi-active-trainings")).toHaveText(String(before + 1));
});

test("TC-31-03 Admin creates a training with an uploaded PDF", async ({ page }) => {
  await uiLogin(page, u.admin.email);
  await page.goto("/training");
  await page.getByTestId("training-new").click();
  const m = page.getByRole("dialog");
  await m.getByLabel("Title").fill(DPB);
  await m.getByLabel("Course PDF").setInputFiles({ name: "dpb.pdf", mimeType: "application/pdf", buffer: PDF });
  await m.getByTestId("training-save").click();
  await expect(row(page, DPB)).toContainText("PDF");
  await expect(row(page, DPB)).toContainText("None");
  const d = await openTraining(page, DPB);
  await d.getByText(`${DPB} (PDF)`).click();
  const preview = page.getByRole("dialog", { name: `${DPB} (PDF)` });
  await expect(preview).toBeVisible();
  await preview.getByRole("button", { name: "Close" }).click();
  // a non-PDF is refused
  await d.getByTestId("training-pdf-input").setInputFiles({ name: "x.pdf", mimeType: "application/pdf", buffer: Buffer.from("<html>") });
  await expect(d.getByRole("alert")).toContainText("the course file must be a PDF");
});

test("TC-31-04 Editor edits, replaces and removes the PDF, retires and reactivates", async ({ page }) => {
  await uiLogin(page, u.editor.email);
  let d = await openTraining(page, DPB);
  await d.getByTestId("training-edit").click();
  const m = page.getByRole("dialog", { name: "Edit training" });
  await m.getByLabel("Course link").fill("https://learn.example.invalid/dpb");
  await m.getByTestId("training-save").click();
  await expect(row(page, DPB)).toContainText("Link + PDF");
  await d.getByTestId("training-pdf-input").setInputFiles({ name: "dpb-v2.pdf", mimeType: "application/pdf", buffer: Buffer.concat([PDF, Buffer.from("v2")]) });
  await expect(d.getByText(`${DPB} (PDF)`)).toBeVisible();
  await d.getByTestId("training-pdf-remove").click();
  await expect(d.getByTestId("training-pdf-remove")).toHaveCount(0);
  await expect(row(page, DPB)).toContainText("Link");
  await d.getByTestId("training-retire").click();
  await expect(d.getByText("retired", { exact: true })).toBeVisible();
  await expect(d.getByTestId("training-assign")).toHaveCount(0);
  await d.getByTestId("training-reactivate").click();
  await expect(d.getByTestId("training-assign")).toBeVisible();
  await expect(row(page, DPB)).toContainText("active");
});

test("TC-31-05 Only an Admin deletes, and only a training nobody was assigned", async ({ page, request }) => {
  const c = await request.post("/api/trainings", { headers: auth(u.editor.token), data: { title: UNUSED } });
  expect(c.status()).toBe(201);
  await uiLogin(page, u.editor.email);
  let d = await openTraining(page, UNUSED);
  await expect(d.getByTestId("training-delete")).toHaveCount(0);

  await uiLogin(page, u.admin.email);
  d = await openTraining(page, UNUSED);
  page.once("dialog", (dlg) => dlg.accept());
  await d.getByTestId("training-delete").click();
  await expect(row(page, UNUSED)).toHaveCount(0);

  // a used training refuses (assign through the API, then try to delete in the UI)
  const used = await request.post("/api/trainings", { headers: auth(u.editor.token), data: { title: `${UNUSED} used` } });
  const usedId = (await used.json()).id;
  await request.post(`/api/trainings/${usedId}/assign`, { headers: auth(u.editor.token),
    data: { due_at: day(40), person_ids: [person.oscar] } });
  d = await openTraining(page, `${UNUSED} used`);
  page.once("dialog", (dlg) => dlg.accept());
  await d.getByTestId("training-delete").click();
  await expect(d.getByRole("alert")).toContainText("retire it instead so the completion record is kept");
});

test("TC-31-06 Editor assigns to selected people and an open assignment is skipped", async ({ page }) => {
  await uiLogin(page, u.editor.email);
  let d = await openTraining(page, PHISH);
  await d.getByTestId("training-assign").click();
  let m = page.getByRole("dialog", { name: `Assign · ${PHISH}` });
  await m.getByLabel("Riley Report").check();
  await m.getByLabel("Pat Nologin").check();
  await m.getByLabel("Due date").fill(day(20));
  await m.getByTestId("assign-submit").click();
  await expect(m.getByTestId("assign-result")).toContainText("Assigned to 2 people");
  await m.getByRole("button", { name: "Done" }).click();

  await d.getByTestId("training-assign").click();
  m = page.getByRole("dialog", { name: `Assign · ${PHISH}` });
  await m.getByLabel("Riley Report").check();
  await m.getByLabel("Due date").fill(day(25));
  await m.getByTestId("assign-submit").click();
  await expect(m.getByTestId("assign-result")).toContainText("Assigned to 0 people");
  await expect(m.getByTestId("assign-result")).toContainText("Riley Report: already has an open assignment");

  await page.goto("/training?tab=assignments");
  for (const who of ["Riley Report", "Pat Nologin"]) {
    await expect(aRow(page, who, PHISH)).toContainText("Assigned");
    await expect(aRow(page, who, PHISH)).toContainText(human(day(20)));
  }
});

test("TC-31-07 Editor assigns by department and to everyone active", async ({ page, request }) => {
  await request.post("/api/trainings", { headers: auth(u.editor.token), data: { title: SA } });
  await request.post("/api/trainings", { headers: auth(u.editor.token), data: { title: ALL } });
  await uiLogin(page, u.editor.email);
  let d = await openTraining(page, SA);
  await d.getByTestId("training-assign").click();
  let m = page.getByRole("dialog", { name: `Assign · ${SA}` });
  await m.getByRole("radio", { name: "A department" }).click();
  await m.getByLabel("Department").selectOption("Ops");
  await m.getByLabel("Due date").fill(day(2));
  await m.getByTestId("assign-submit").click();
  await expect(m.getByTestId("assign-result")).toContainText("Assigned to 3 people");
  await expect(m.getByTestId("assign-result")).toContainText("Ivan Inactive: inactive");
  await m.getByRole("button", { name: "Done" }).click();

  d = await openTraining(page, ALL);
  await d.getByTestId("training-assign").click();
  m = page.getByRole("dialog", { name: `Assign · ${ALL}` });
  await m.getByRole("radio", { name: "Everyone active" }).click();
  await m.getByLabel("Due date").fill(day(30));
  await m.getByTestId("assign-submit").click();
  // owner + Ada, Eddie, Val, Morgan, Riley, Nadia, Pat, Oscar = 9 active; Ivan skipped
  await expect(m.getByTestId("assign-result")).toContainText("Assigned to 9 people");
  await expect(m.getByTestId("assign-result")).toContainText("Ivan Inactive: inactive");

  const names = (await assignmentsFor(request, SA)).map((a) => a.full_name).sort();
  expect(names).toEqual(["Morgan Manager", "Pat Nologin", "Riley Report"]);
});

test("TC-31-08 The assignee completes their own training with a note", async ({ page, context }) => {
  await uiLogin(page, u.assignee.email);
  await page.goto("/training?tab=mine");
  const card = page.getByTestId("my-training-card").filter({ hasText: SA });
  await expect(card).toBeVisible();
  const phish = page.getByTestId("my-training-card").filter({ hasText: PHISH });
  const link = phish.getByTestId("training-open-link");
  await expect(link).toHaveAttribute("href", "https://learn.example.invalid/phish");
  await expect(link).toHaveAttribute("target", "_blank");
  await expect(link).toHaveAttribute("rel", /noopener/);
  await page.locator("div.card", { has: card }).getByTestId("mark-complete").click();
  const m = page.getByRole("dialog", { name: "Mark training complete" });
  await expect(m).toContainText(`Riley Report · ${SA}`);
  await m.getByLabel("Note").fill("Watched the full module");
  await m.getByTestId("complete-submit").click();
  await expect(m).toHaveCount(0);
  await expect(page.getByTestId("my-training-card").filter({ hasText: SA })).toHaveCount(0);
  const hist = aRow(page, "Riley Report", SA);
  await expect(hist).toContainText("Completed");
  await expect(hist).toContainText(human(day(0)));
  await page.goto("/training?tab=assignments");
  await expect(aRow(page, "Riley Report", SA)).toContainText("Completed");
});

test("TC-31-09 The manager completes a direct report's training (no login)", async ({ page }) => {
  await uiLogin(page, u.manager.email);
  await page.goto("/training?tab=mine");
  const team = page.getByTestId("my-team");
  await expect(team.locator('[data-person="Riley Report"]').first()).toBeVisible();
  const pat = team.locator(`[data-testid="assignment-row"][data-person="Pat Nologin"][data-training="${SA}"]`);
  await pat.getByTestId("mark-complete").click();
  const m = page.getByRole("dialog", { name: "Mark training complete" });
  await expect(m.getByTestId("waive-open")).toHaveCount(0);
  await m.getByTestId("complete-submit").click();
  await expect(pat).toContainText("Completed");
});

test("TC-31-10 Editor completes with an uploaded certificate, kept as evidence", async ({ page }) => {
  await uiLogin(page, u.editor.email);
  await page.goto("/training?tab=assignments");
  const r = aRow(page, "Oscar Other", ALL);
  await r.getByTestId("mark-complete").click();
  const m = page.getByRole("dialog", { name: "Mark training complete" });
  await m.getByTestId("complete-file-input").setInputFiles({ name: "oscar-certificate.pdf", mimeType: "application/pdf", buffer: PDF });
  await expect(m.getByLabel("Chosen evidence")).toHaveValue("oscar-certificate.pdf");
  await m.getByLabel("Note").fill("certificate attached");
  await m.getByTestId("complete-submit").click();
  await expect(r).toContainText("Completed");
  await r.getByText(`${ALL} · Oscar Other`).click();
  await expect(page.getByRole("dialog", { name: `${ALL} · Oscar Other` })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.goto("/evidence");
  await expect(page.getByText(`${ALL} · Oscar Other`)).toBeVisible();
});

test("TC-31-11 Editor completes by choosing existing evidence", async ({ page, request }) => {
  await uiLogin(page, u.editor.email);
  await page.goto("/training?tab=assignments");
  const r = aRow(page, "Ada Admin", ALL);
  await r.getByTestId("mark-complete").click();
  const m = page.getByRole("dialog", { name: "Mark training complete" });
  await m.getByTestId("choose-evidence").click();
  await m.getByLabel("Evidence item").selectOption({ label: existingEvidenceTitle });
  await m.getByTestId("complete-submit").click();
  await expect(r).toContainText("Completed");
  await expect(r.getByText(existingEvidenceTitle)).toBeVisible();
  const a = (await assignmentsFor(request, ALL)).find((x) => x.full_name === "Ada Admin");
  expect(a.evidence_title).toBe(existingEvidenceTitle);
});

test("TC-31-12 Anyone else is refused: no button, and the API answers 403", async ({ page, request }) => {
  await uiLogin(page, u.viewer.email);
  await page.goto("/training?tab=assignments");
  await expect(aRow(page, "Morgan Manager", ALL)).toBeVisible();
  await expect(aRow(page, "Morgan Manager", ALL).getByTestId("mark-complete")).toHaveCount(0);
  const id = await assignmentId(request, ALL, "Morgan Manager");
  for (const tok of [u.viewer.token, u.noperm.token, u.assignee.token]) {
    const r = await request.post(`/api/training-assignments/${id}/complete`, { headers: auth(tok), multipart: { note: "x" } });
    expect(r.status()).toBe(403);
    expect((await r.json()).detail).toContain("Only the assignee, their manager or a training editor");
  }
});

test("TC-31-13 Editor waives with a reason; the Viewer cannot", async ({ page }) => {
  await uiLogin(page, u.editor.email);
  await page.goto("/training?tab=assignments");
  const r = aRow(page, "Morgan Manager", ALL);
  await r.getByTestId("mark-complete").click();
  let m = page.getByRole("dialog", { name: "Mark training complete" });
  await m.getByTestId("waive-open").click();
  m = page.getByRole("dialog", { name: "Waive training" });
  await m.getByLabel("Waive reason").fill("On leave this cycle");
  await m.getByTestId("waive-submit").click();
  await expect(r).toContainText("Waived");
  await expect(r).toContainText("Waived: On leave this cycle");

  await uiLogin(page, u.viewer.email);
  await page.goto("/training?tab=assignments");
  await expect(page.getByTestId("training-view-only")).toBeVisible();
  await expect(aRow(page, "Morgan Manager", ALL)).toContainText("Waived: On leave this cycle");
  await expect(page.getByTestId("waive-open")).toHaveCount(0);
});

test("TC-31-14 A recurring training opens its next cycle from the due date", async ({ page, request }) => {
  const next = addMonths(day(20), 6);
  await uiLogin(page, u.assignee.email);
  await page.goto("/training?tab=mine");
  const card = page.getByTestId("my-training-card").filter({ hasText: PHISH });
  await page.locator("div.card", { has: card }).getByTestId("mark-complete").click();
  const m = page.getByRole("dialog", { name: "Mark training complete" });
  await expect(m.getByTestId("recurrence-hint")).toHaveText(
    `This training repeats every 6 months. The next assignment will be due ${human(next)}, counted from the due date, not from today.`);
  await m.getByTestId("complete-submit").click();
  await expect(m).toHaveCount(0);
  const nextCard = page.getByTestId("my-training-card").filter({ hasText: PHISH });
  await expect(nextCard).toContainText(`Due ${human(next)}`);
  const rows = (await assignmentsFor(request, PHISH)).filter((a) => a.full_name === "Riley Report");
  expect(rows.map((a) => [a.status, a.due_at]).sort()).toEqual([["ASSIGNED", next], ["COMPLETED", day(20)]].sort());
});

test("TC-31-15 Past its due date an assignment goes overdue and still completes", async ({ page, request }) => {
  const c = await request.post("/api/trainings", { headers: auth(u.editor.token),
    data: { title: LATE, owner_person_id: u.editor.personId } });
  const lateId = (await c.json()).id;
  const a = await request.post(`/api/trainings/${lateId}/assign`, { headers: auth(u.editor.token),
    data: { due_at: day(-3), person_ids: [u.assignee.personId] } });
  expect(a.status()).toBe(201);
  runMaintenance();

  await uiLogin(page, u.editor.email);
  await page.goto("/training?tab=assignments");
  const r = aRow(page, "Riley Report", LATE);
  await expect(r).toContainText("Overdue");
  await expect(page.getByTestId("assignment-row").first()).toHaveAttribute("data-status", "OVERDUE");
  await page.goto("/training");
  await expect(row(page, LATE)).toContainText("1 overdue");
  await expect(page.getByTestId("training-kpi-overdue")).toHaveText(/^[1-9]\d*$/);

  await uiLogin(page, u.assignee.email);
  await page.goto("/training?tab=mine");
  const card = page.getByTestId("my-training-card").filter({ hasText: LATE });
  await expect(card).toContainText(`Was due ${human(day(-3))}`);
  await expect(card.getByText("Overdue", { exact: true })).toBeVisible();
  const notes = await request.get("/api/notifications", { headers: auth(u.assignee.token) });
  expect((await notes.json()).map((n: any) => n.title)).toContain(`Training overdue: ${LATE}`);
  const ownerNotes = await request.get("/api/notifications", { headers: auth(u.editor.token) });
  expect((await ownerNotes.json()).map((n: any) => n.title)).toContain(`Training overdue: Riley Report · ${LATE}`);
  await expect(page.locator("div.card", { has: card }).getByTestId("mark-complete")).toBeVisible();
});

test("TC-31-16 The dashboard's Training due queue comes from the work queue", async ({ page }) => {
  await uiLogin(page, u.viewer.email);
  await page.goto("/");
  const q = page.locator("div.card", { has: page.getByRole("heading", { name: /Training due/ }) });
  await expect(q).toBeVisible();
  const items = q.locator("div.border-t");
  await expect(items.first()).toContainText(`Riley Report · ${LATE}`);
  await expect(items.first()).toContainText("overdue");
  await expect(q).toContainText(`Morgan Manager · ${SA}`);             // due D+2, still open
  await expect(q).not.toContainText(ALL);                               // due D+30
  await expect(q).not.toContainText(`Riley Report · ${SA}`);            // completed

  await uiLogin(page, u.noperm.email);
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /Training due/ })).toHaveCount(0);
});

test("TC-31-17 The Viewer reads everything and changes nothing", async ({ page }) => {
  await uiLogin(page, u.viewer.email);
  await page.goto("/training");
  await expect(page.getByTestId("training-kpi-active-trainings")).toBeVisible();
  await expect(page.getByTestId("training-new")).toHaveCount(0);
  await expect(page.getByTestId("training-report")).toBeVisible();
  const d = await openTraining(page, PHISH);
  for (const id of ["training-assign", "training-edit", "training-retire", "training-delete", "training-pdf-upload"])
    await expect(d.getByTestId(id)).toHaveCount(0);
  await page.keyboard.press("Escape");
  await page.goto("/training?tab=assignments");
  await expect(page.getByTestId("training-view-only")).toBeVisible();
  // Val manages nobody: the only Mark complete she gets is on her own "Everyone" row
  await expect(page.getByTestId("mark-complete")).toHaveCount(1);
  await expect(aRow(page, "Val Viewer", ALL).getByTestId("mark-complete")).toBeVisible();
});

test("TC-31-18 A role without the module sees only My training and completes its own", async ({ page }) => {
  await uiLogin(page, u.noperm.email);
  await page.goto("/training?tab=catalogue");
  await expect(page.getByTestId("training-tab-mine")).toHaveAttribute("aria-selected", "true");
  await expect(page.getByTestId("training-row")).toHaveCount(0);
  await expect(page.getByTestId("training-kpi-active-trainings")).toHaveCount(0);
  await expect(page.getByTestId("training-report")).toHaveCount(0);
  const card = page.getByTestId("my-training-card").filter({ hasText: ALL });
  await page.locator("div.card", { has: card }).getByTestId("mark-complete").click();
  const m = page.getByRole("dialog", { name: "Mark training complete" });
  await expect(m.getByTestId("choose-evidence")).toHaveCount(0);
  await m.getByTestId("complete-file-input").setInputFiles({ name: "nadia.pdf", mimeType: "application/pdf", buffer: PDF });
  await m.getByTestId("complete-submit").click();
  await expect(aRow(page, "Nadia Noperm", ALL)).toContainText("Completed");
  await expect(aRow(page, "Nadia Noperm", ALL).getByText(`${ALL} · Nadia Noperm`)).toBeVisible();
});

test("TC-31-19 The person drawer shows training history", async ({ page }) => {
  for (const email of [u.admin.email, u.viewer.email]) {
    await uiLogin(page, email);
    await page.goto(`/people/view/${u.assignee.personId}`);
    let section = page.getByTestId("person-training");
    if (!(await section.isVisible().catch(() => false))) {
      await page.goto("/people");
      await page.getByText("Riley Report", { exact: true }).first().click();
      section = page.getByTestId("person-training");
    }
    await expect(section).toBeVisible();
    await expect(section).toContainText(SA);
    await expect(section.locator(`[data-training="${SA}"]`)).toContainText("Completed");
    await expect(section.locator(`[data-training="${LATE}"]`)).toContainText("Overdue");
  }
  await uiLogin(page, u.noperm.email);
  await expect((await peopleGroup(page)).getByRole("link", { name: "People", exact: true })).toHaveCount(0);
});

test("TC-31-20 Completion report downloads as PDF and CSV", async ({ page }) => {
  await uiLogin(page, u.admin.email);
  await page.goto("/training");
  const [pdf] = await Promise.all([page.waitForEvent("download"), page.getByTestId("training-report").click()]);
  expect(pdf.suggestedFilename()).toMatch(/^training-completion-\d{4}-\d{2}-\d{2}\.pdf$/);
  const pdfPath = await pdf.path();
  const fs = await import("node:fs");
  expect(fs.readFileSync(pdfPath!).subarray(0, 4).toString()).toBe("%PDF");
  const d = await openTraining(page, SA);
  const [csv] = await Promise.all([page.waitForEvent("download"), d.getByRole("button", { name: "Report (CSV)" }).click()]);
  const lines = fs.readFileSync((await csv.path())!, "utf-8").replace(/^\uFEFF/, "").trim().split(/\r?\n/);
  expect(lines[0]).toBe("training,person,department,due_on,completed_on,status,evidence,completion_note,waive_note");
  expect(lines.length).toBe(4);                                          // Morgan, Pat, Riley
});

test("TC-31-21 Another organisation cannot see or complete any of it", async ({ request }) => {
  const list = await request.get("/api/trainings", { headers: auth(org2Token) });
  expect((await list.json()).map((t: any) => t.title)).not.toContain(PHISH);
  const tid = await trainingId(request, PHISH);
  expect((await request.get(`/api/trainings/${tid}`, { headers: auth(org2Token) })).status()).toBe(404);
  const aid = await assignmentId(request, PHISH, "Pat Nologin");
  const r = await request.post(`/api/training-assignments/${aid}/complete`, { headers: auth(org2Token), multipart: { note: "x" } });
  expect(r.status()).toBe(404);
});

test("TC-31-22 The Super Admin sees KPIs that match the data and every action", async ({ page, request }) => {
  const sum = await (await request.get("/api/training/summary", { headers: auth(ownerToken) })).json();
  await uiLogin(page, ownerEmail);
  await page.goto("/training");
  await expect(page.getByTestId("training-kpi-active-trainings")).toHaveText(String(sum.active_trainings));
  await expect(page.getByTestId("training-kpi-open-assignments")).toHaveText(String(sum.open_assignments));
  await expect(page.getByTestId("training-kpi-overdue")).toHaveText(String(sum.overdue));
  await expect(page.getByTestId("training-kpi-completed-this-year")).toHaveText(String(sum.completed_this_year));
  expect(sum.completed_this_year).toBeGreaterThanOrEqual(6);
  expect(sum.overdue).toBeGreaterThanOrEqual(1);
  await expect(page.getByTestId("training-new")).toBeVisible();
  const d = await openTraining(page, `${UNUSED} used`);
  for (const id of ["training-assign", "training-edit", "training-retire", "training-delete", "training-pdf-upload"])
    await expect(d.getByTestId(id)).toBeVisible();
});
