import { test, expect, APIRequestContext, Download, Page } from "@playwright/test";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * #29 — policy templates, the downloadable readiness report and the Statement of Applicability,
 * end to end in a real browser. One test per manual case in docs/testcases/29.md (TC-01 …
 * TC-17; TC-18 is the psql migration check).
 *
 * Self-contained: signs up its own organisation (its owner is the super admin) and invites an
 * Admin, an Editor, a Viewer and a "Controls only" login (custom role without the documents and
 * soa modules). Downloaded PDF and DOCX files are opened with pypdf / python-docx from the repo
 * venv, so "the file opens" is checked by a real parser, not by a magic number.
 */

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const PASSWORD = "Passw0rdOne";
const TEMP = "Temp1234x";
const stamp = Date.now();
const ORG = `Templates Org ${stamp}`;
const JUST = "No server rooms; hosting is with a certified cloud provider.";

const auth = (t: string) => ({ Authorization: `Bearer ${t}` });
type Login = { email: string; token: string };
const who: Record<"owner" | "admin" | "editor" | "viewer" | "noperm", Login> = {} as any;
const fw: Record<string, { id: string; name: string; clause_count: number }> = {};
let orgFwId = "";

async function apiLogin(request: APIRequestContext, email: string, password: string) {
  const r = await request.post("/api/auth/login", { data: { email, password } });
  expect(r.status(), await r.text()).toBe(200);
  return (await r.json()).access_token as string;
}

async function makeUser(request: APIRequestContext, roleId: string, tag: string): Promise<Login> {
  const email = `${tag}-${stamp}@example.com`;
  const p = await request.post("/api/people", { headers: auth(who.owner.token),
    data: { full_name: `${tag[0].toUpperCase()}${tag.slice(1)} Person`, email } });
  expect(p.status(), await p.text()).toBe(201);
  const inv = await request.post(`/api/people/${(await p.json()).id}/invite`, { headers: auth(who.owner.token),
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

/** Text of a downloaded PDF or DOCX, read by the same parsers the pytest suite uses. */
async function fileText(dl: Download): Promise<string> {
  const file = await dl.path();
  const kind = dl.suggestedFilename().endsWith(".pdf") ? "pdf" : "docx";
  const py = kind === "pdf"
    ? "import sys,pypdf;print(' '.join((p.extract_text() or '') for p in pypdf.PdfReader(sys.argv[1]).pages))"
    : "import sys,docx;d=docx.Document(sys.argv[1]);print(' '.join([p.text for p in d.paragraphs]+[c.text for t in d.tables for r in t.rows for c in r.cells]))";
  return execFileSync(path.join(REPO, ".venv/bin/python"), ["-I", "-c", py, file!], { encoding: "utf8" })
    .replace(/\s+/g, " ");
}

async function download(page: Page, click: () => Promise<void>) {
  const [dl] = await Promise.all([page.waitForEvent("download"), click()]);
  return dl;
}

async function templateId(request: APIRequestContext, title: string) {
  const r = await request.get("/api/policy-templates", { headers: auth(who.owner.token) });
  return (await r.json()).templates.find((t: any) => t.title === title)?.id as string | undefined;
}

const card = (page: Page, title: string) =>
  page.getByTestId("template-card").filter({ has: page.getByRole("heading", { name: title, exact: true }) });

async function openTemplates(page: Page) {
  await page.goto("/documents");
  await page.getByRole("navigation", { name: "Documents sections" }).getByRole("link", { name: "Templates" }).click();
  await expect(page).toHaveURL(/\/documents\?tab=templates$/);
  await expect(page.getByRole("heading", { name: "Policy templates" })).toBeVisible();
}

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => {
  const email = `owner-${stamp}@example.com`;
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Templates Owner", email, password: PASSWORD, organisation_name: ORG, gst_number: null } });
  expect(s.status(), await s.text()).toBe(201);
  who.owner = { email, token: (await s.json()).access_token };
  const h = auth(who.owner.token);

  const roles: Record<string, string> = Object.fromEntries(
    (await (await request.get("/api/roles", { headers: h })).json()).map((r: any) => [r.name, r.id]));
  const custom = await request.post("/api/roles", { headers: h, data: {
    name: "Controls only", permissions: ["dashboard.view", "controls.view", "controls.edit", "evidence.view"] } });
  expect(custom.status(), await custom.text()).toBe(201);
  who.admin = await makeUser(request, roles["Admin"], "admin");
  who.editor = await makeUser(request, roles["Editor"], "editor");
  who.viewer = await makeUser(request, roles["Viewer"], "viewer");
  who.noperm = await makeUser(request, (await custom.json()).id, "noperm");

  for (const f of await (await request.get("/api/frameworks", { headers: h })).json()) fw[f.code] = f;

  // ISO readiness fixture: A.8.5 covered (control + current evidence), A.5.15 mapped but unproven
  const controls = await (await request.get("/api/library/controls", { headers: h })).json();
  const ctl = (code: string) => controls.find((c: any) => c.code === code).id;
  const clauses = await (await request.get(`/api/frameworks/${fw["ISO27001-2022"].id}/clauses`, { headers: h })).json();
  const clause = (ref: string) => clauses.find((c: any) => c.ref === ref).id;
  for (const [c, ref] of [["AM 3.a", "A.8.5"], ["AM 1.a", "A.5.15"]]) {
    const m = await request.post(`/api/library/controls/${ctl(c)}/clauses`, { headers: h, data: { clause_id: clause(ref) } });
    expect(m.status(), await m.text()).toBe(201);
  }
  const ev = await request.post("/api/evidence", { headers: h, multipart: {
    title: `MFA screenshot ${stamp}`, evidence_type: "Screenshot", control_ids: ctl("AM 3.a"), valid_until: "2099-12-31",
    file: { name: "mfa.txt", mimeType: "text/plain", buffer: Buffer.from("proof") } } });
  expect(ev.status(), await ev.text()).toBe(201);

  // an organisation-defined framework for TC-14
  const of = await request.post("/api/frameworks", { headers: h, data: { code: `VQ-${stamp}`, name: "Bank vendor questionnaire" } });
  expect(of.status(), await of.text()).toBe(201);
  orgFwId = (await of.json()).id;
  for (const [i, [ref, title]] of [["VQ-1", "Encryption of customer data"], ["VQ-2", "On-site data centre"]].entries()) {
    const c = await request.post(`/api/frameworks/${orgFwId}/clauses`, { headers: h, data: { ref, title, sort_order: i } });
    expect(c.status(), await c.text()).toBe(201);
  }
});

// ───────────────────────────────────────────────────────────── policy templates

test("TC-01 Super admin: Templates tab lists the 15 built-in templates", async ({ page }) => {
  await uiLogin(page, who.owner.email);
  await page.goto("/documents");
  const tabs = page.getByRole("navigation", { name: "Documents sections" });
  for (const t of ["All documents", "Policies", "Procedures", "Templates"]) await expect(tabs.getByRole("link", { name: t })).toBeVisible();
  await openTemplates(page);
  await expect(page.getByTestId("template-card")).toHaveCount(15);
  await expect(page.getByTestId("template-card").filter({ hasText: "Built-in" })).toHaveCount(15);
  await expect(page.getByRole("button", { name: /^All 15$/ })).toBeVisible();
  for (const f of ["ISO 27001", "SOC 2", "RBI-IT"]) await expect(page.getByRole("button", { name: new RegExp(`^${f} \\d+$`) })).toBeVisible();
  await expect(card(page, "Access Control Policy").getByText("A.5.15")).toBeVisible();
});

test("TC-02 Super admin: filter by framework and search", async ({ page }) => {
  await uiLogin(page, who.owner.email);
  await openTemplates(page);
  for (const f of ["RBI-IT", "SOC 2"]) {
    const chip = page.getByRole("button", { name: new RegExp(`^${f} \\d+$`) });
    const n = Number((await chip.innerText()).match(/(\d+)\s*$/)![1]);
    await chip.click();
    await expect(page.getByTestId("template-card")).toHaveCount(n);
    expect(n).toBeGreaterThan(0);
    // every starter template maps to ISO 27001 and SOC 2; RBI-IT is the one that narrows
    if (f === "RBI-IT") expect(n).toBeLessThan(15);
    for (const c of await page.getByTestId("template-card").all()) await expect(c.getByText(f, { exact: true })).toBeVisible();
  }
  await page.getByRole("button", { name: /^All 15$/ }).click();
  await expect(page.getByTestId("template-card")).toHaveCount(15);
  await page.getByLabel("Search templates").fill("backup");
  await expect(page.getByTestId("template-card")).toHaveCount(1);
  await expect(card(page, "Backup and Recovery Policy")).toBeVisible();
  await page.getByLabel("Search templates").fill("zzzz-nothing");
  await expect(page.getByText("No templates match.")).toBeVisible();
});

test("TC-03 Super admin: preview a template", async ({ page }) => {
  await uiLogin(page, who.owner.email);
  await openTemplates(page);
  await card(page, "Incident Response Plan").getByRole("button", { name: "Preview" }).click();
  const dlg = page.getByRole("dialog");
  await expect(dlg.getByText("Preview template")).toBeVisible();
  const body = dlg.getByTestId("template-body");
  await expect(body.getByRole("heading", { name: /^1\. / })).toBeVisible();
  await expect(body.locator("mark[data-placeholder]").first()).toBeVisible();
  await expect(body.locator("mark[data-placeholder]", { hasText: "[Organisation name]" }).first()).toBeVisible();
  await expect(dlg.getByText("Built-in starter template")).toBeVisible();
  await expect(dlg.getByText("ISO 27001", { exact: true })).toBeVisible();
  await expect(dlg.getByText("A.5.24", { exact: true })).toBeVisible();
  await dlg.getByText("Close", { exact: true }).click();
  await expect(dlg).toHaveCount(0);
  await expect(card(page, "Incident Response Plan").getByText("Not used yet")).toBeVisible();
});

test("TC-04 Editor: use template creates a policy draft", async ({ page }) => {
  await uiLogin(page, who.editor.email);
  await openTemplates(page);
  await card(page, "Access Control Policy").getByRole("button", { name: "Use template" }).click();
  await expect(page).toHaveURL(/\/documents\/[0-9a-f-]{36}$/);
  await expect(page.getByText(/Draft · v1\.0/).first()).toBeVisible();
  await expect(page.getByTestId("started-from")).toContainText("From template Access Control Policy");
  const editor = page.locator(".ProseMirror");
  await expect(editor).toContainText(ORG);
  await expect(editor).not.toContainText("[Organisation name]");
  await expect(editor).toContainText("[");                       // other placeholders left to fill
  await page.getByTestId("started-from").getByRole("link").click();
  await expect(page.getByText(/Draft · v1\.0/).first()).toBeVisible();     // the template's own page
  await openTemplates(page);
  await expect(card(page, "Access Control Policy").getByText("Draft started: Access Control Policy")).toBeVisible();
});

test("TC-05 Editor: templates stay out of the document list", async ({ page }) => {
  await uiLogin(page, who.editor.email);
  await page.goto("/documents");
  await expect(page.getByRole("row", { name: /Access Control Policy/ }).first()).toBeVisible();
  await expect(page.getByText("Physical Security Policy")).toHaveCount(0);
  await page.getByRole("navigation", { name: "Documents sections" }).getByRole("link", { name: "Policies" }).click();
  await expect(page).toHaveURL(/type=POLICY/);
  await expect(page.getByRole("row", { name: /Access Control Policy/ }).first()).toBeVisible();
  await expect(page.getByText("Physical Security Policy")).toHaveCount(0);
});

test("TC-06 Admin: save a published policy as a template", async ({ page, request }) => {
  // publish a policy made from a template, through the API, as the precondition
  const h = auth(who.owner.token);
  const tid = await templateId(request, "Information Security Policy");
  const doc = await (await request.post(`/api/policy-templates/${tid}/use`, { headers: h,
    data: { title: `Infosec policy ${stamp}` } })).json();
  const d = await (await request.get(`/api/documents/${doc.id}`, { headers: h })).json();
  const approver = (await (await request.get("/api/people", { headers: h })).json())
    .find((p: any) => p.email === who.owner.email).id;
  const sub = await request.post(`/api/documents/${doc.id}/versions/${d.open_version.id}/submit`, { headers: h,
    data: { threshold_required: 1, approver_person_ids: [approver] } });
  expect(sub.status(), await sub.text()).toBe(201);
  expect((await request.post(`/api/documents/approvals/${(await sub.json()).approval_id}/decide`, { headers: h,
    data: { approver_person_id: approver, state: "APPROVED" } })).status()).toBe(200);
  expect((await request.post(`/api/documents/${doc.id}/versions/${d.open_version.id}/publish`, { headers: h })).status()).toBe(200);
  // link it to a control mapped to A.8.5 so the template gets a derived clause tag
  const controls = await (await request.get("/api/library/controls", { headers: h })).json();
  await request.post(`/api/library/controls/${controls.find((c: any) => c.code === "AM 3.a").id}/documents`,
    { headers: h, data: { document_id: doc.id } });

  await uiLogin(page, who.admin.email);
  await openTemplates(page);
  await page.getByRole("button", { name: "Save a policy as template" }).click();
  const dlg = page.getByRole("dialog");
  await dlg.getByLabel("Published document").selectOption({ label: `Infosec policy ${stamp} · v1.0` });
  await expect(dlg.getByLabel("Template title")).toHaveValue(`Infosec policy ${stamp} (template)`);
  await dlg.getByRole("button", { name: "Save as template" }).click();
  await expect(dlg.getByRole("status")).toContainText("tagged to 1 clause");
  await dlg.getByText("Close", { exact: true }).click();
  await page.getByRole("button", { name: /^Our templates 1$/ }).click();
  await expect(page.getByTestId("template-card")).toHaveCount(1);
  const mine = card(page, `Infosec policy ${stamp} (template)`);
  await expect(mine.getByText("Ours")).toBeVisible();
  await expect(mine.getByText("A.8.5")).toBeVisible();
});

test("TC-07 Super admin: load starter templates restores a removed built-in", async ({ page, request }) => {
  const tid = await templateId(request, "Physical Security Policy");
  await uiLogin(page, who.owner.email);
  await page.goto(`/documents/${tid}`);
  page.once("dialog", (d) => d.accept());
  await page.getByRole("button", { name: "Delete" }).click();
  await expect(page).toHaveURL(/\/documents$/);
  await openTemplates(page);
  await expect(page.getByText("1 of the 15 starter templates are not in your library.")).toBeVisible();
  await expect(card(page, "Physical Security Policy")).toHaveCount(0);
  await page.getByRole("button", { name: "Load starter templates" }).click();
  await expect(page.getByRole("status")).toHaveText("Loaded 1 starter template.");
  await expect(card(page, "Physical Security Policy")).toBeVisible();
  await expect(page.getByText(/starter templates are not in your library/)).toHaveCount(0);
});

test("TC-08 Viewer: browse and preview only", async ({ page }) => {
  await uiLogin(page, who.viewer.email);
  await openTemplates(page);
  await expect(page.getByRole("note")).toContainText("View only");
  await expect(page.getByRole("button", { name: "Use template" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Save a policy as template" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Load starter templates" })).toHaveCount(0);
  await card(page, "Cryptography Policy").getByRole("button", { name: "Preview" }).click();
  const dlg = page.getByRole("dialog");
  await expect(dlg.getByTestId("template-body")).toBeVisible();
  await expect(dlg.getByRole("button", { name: /Use template/ })).toHaveCount(0);
  await expect(dlg.getByRole("link", { name: "Edit template" })).toHaveCount(0);
});

test("TC-09 No permission: templates are not allowed", async ({ page }) => {
  await uiLogin(page, who.noperm.email);
  await expect(page.getByRole("link", { name: "Documents", exact: true })).toHaveCount(0);
  await page.goto("/documents?tab=templates");
  await expect(page.getByTestId("not-allowed")).toBeVisible();
  await expect(page.getByTestId("template-card")).toHaveCount(0);
});

// ───────────────────────────────────────────────────────────── readiness report

test("TC-10 Super admin: ISO readiness screen and PDF/DOCX report", async ({ page, request }) => {
  const iso = fw["ISO27001-2022"];
  const r = await (await request.get(`/api/frameworks/${iso.id}/readiness`, { headers: auth(who.owner.token) })).json();
  await uiLogin(page, who.owner.email);
  await page.goto("/controls");
  await page.getByRole("link", { name: "Certifications" }).click();
  await page.getByRole("link", { name: iso.name }).click();
  const sum = page.getByTestId("readiness-summary");
  await expect(sum).toContainText(`Clauses${r.total}`);
  await expect(sum).toContainText(`Covered${r.summary.covered}`);
  await expect(sum).toContainText(`No proof${r.summary.stale}`);
  await expect(sum).toContainText(`Unmapped${r.summary.uncovered}`);
  for (const chip of [`All ${r.total}`, `Covered ${r.summary.covered}`, `No proof ${r.summary.stale}`, `Not mapped ${r.summary.uncovered}`])
    await expect(page.getByRole("button", { name: chip, exact: true })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Suggested policy template" })).toBeVisible();
  const row = page.getByTestId("readiness-row").filter({ hasText: "A.5.15" });
  await expect(row.getByText("No current proof")).toBeVisible();
  await expect(row.getByRole("link", { name: /Access Control Policy \(draft\)/ })).toBeVisible();

  const pdf = await download(page, () => page.getByRole("button", { name: "Download report" }).click());
  expect(pdf.suggestedFilename()).toMatch(/^ISO27001-2022 readiness report \d{4}-\d{2}-\d{2}\.pdf$/);
  const pt = await fileText(pdf);
  const pct = Math.round((100 * r.summary.covered) / r.total);
  expect(pt).toContain(`${r.summary.covered} (${pct}%)`);
  expect(pt).toContain("A.5.15");
  expect(pt).toContain(String(r.total));

  await page.getByRole("button", { name: "Report format" }).click();
  const docx = await download(page, () => page.getByRole("menuitem", { name: "Word (.docx)" }).click());
  expect(docx.suggestedFilename()).toMatch(/\.docx$/);
  const dt = await fileText(docx);
  expect(dt).toContain(String(r.summary.uncovered));
  expect(dt).toContain("A.8.5");
  expect(dt).toContain("AM 3.a");
});

test("TC-11 Viewer: readiness report for SOC 2 and RBI-IT", async ({ page }) => {
  await uiLogin(page, who.viewer.email);
  for (const code of ["SOC2", "RBI-ITO"]) {
    await page.goto(`/frameworks/${fw[code].id}`);
    await expect(page.getByTestId("readiness-summary")).toContainText(`Clauses${fw[code].clause_count}`);
    const pdf = await download(page, () => page.getByRole("button", { name: "Download report" }).click());
    expect(pdf.suggestedFilename()).toContain(code);
    expect(await fileText(pdf)).toContain(String(fw[code].clause_count));
    await page.getByRole("button", { name: "Report format" }).click();
    const docx = await download(page, () => page.getByRole("menuitem", { name: "Word (.docx)" }).click());
    expect(await fileText(docx)).toContain(String(fw[code].clause_count));
  }
});

// ───────────────────────────────────────────────────────────── statement of applicability

test("TC-12 Super admin: edit the ISO 27001 SoA", async ({ page }) => {
  const iso = fw["ISO27001-2022"];
  await uiLogin(page, who.owner.email);
  await page.goto(`/frameworks/${iso.id}`);
  await page.getByRole("link", { name: "SoA", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/frameworks/${iso.id}/soa$`));
  await expect(page.getByRole("heading", { name: "Statement of Applicability" })).toBeVisible();
  await expect(page.getByTestId("soa-row")).toHaveCount(iso.clause_count);
  await expect(page.getByTestId("soa-applicable")).toHaveText(String(iso.clause_count));
  await expect(page.getByText("Not exported", { exact: true })).toBeVisible();

  await page.getByRole("switch", { name: "A.7.11 applicable" }).click();
  await expect(page.getByText("Justification required when not applicable")).toBeVisible();
  await expect(page.getByTestId("soa-not-applicable")).toHaveText("0");
  await page.getByLabel("A.7.11 justification").fill(JUST);
  await page.getByLabel("A.7.11 justification").press("Enter");
  await expect(page.getByTestId("soa-not-applicable")).toHaveText("1");
  await expect(page.getByText("Justification required when not applicable")).toHaveCount(0);

  const a51 = page.locator('[data-testid="soa-row"][data-ref="A.5.1"]');
  await expect(a51.getByText("suggested")).toBeVisible();
  await page.getByLabel("A.5.1 implementation").selectOption("PLANNED");
  await expect(a51.getByText("suggested")).toHaveCount(0);
  // A.8.5 is covered in readiness: the suggestion is Implemented, with the "Business" reason
  const a85 = page.locator('[data-testid="soa-row"][data-ref="A.8.5"]');
  await expect(page.getByLabel("A.8.5 implementation")).toHaveValue("IMPLEMENTED");
  await expect(a85.getByText("Business", { exact: true })).toBeVisible();

  await page.reload();
  await expect(page.getByRole("switch", { name: "A.7.11 applicable" })).toHaveAttribute("aria-checked", "false");
  await expect(page.getByLabel("A.7.11 justification")).toHaveValue(JUST);
  await expect(page.getByLabel("A.5.1 implementation")).toHaveValue("PLANNED");
});

test("TC-13 Editor: export the SoA and store it as a document", async ({ page }) => {
  const iso = fw["ISO27001-2022"];
  await uiLogin(page, who.editor.email);
  await page.goto(`/frameworks/${iso.id}/soa`);
  const pdf = await download(page, () => page.getByRole("button", { name: "Export SoA" }).click());
  expect(pdf.suggestedFilename()).toMatch(/\.pdf$/);
  expect(await fileText(pdf)).toContain("A.7.11");
  await expect(page.getByRole("status")).toContainText("stored as SoA document v1.0");
  await expect(page.getByText("Draft", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "SoA format" }).click();
  const docx = await download(page, () => page.getByRole("menuitem", { name: "Word (.docx)" }).click());
  expect(await fileText(docx)).toContain(JUST);
  await expect(page.getByRole("status")).toContainText("v1.0");

  await page.getByRole("link", { name: "v1.0" }).click();
  await expect(page).toHaveURL(/\/documents\/[0-9a-f-]{36}$/);
  await expect(page.getByText("soa", { exact: true })).toBeVisible();
  await expect(page.getByText(JUST).first()).toBeVisible();
});

test("TC-14 Editor: SoA for SOC 2, RBI-IT and an organisation-defined framework", async ({ page }) => {
  await uiLogin(page, who.editor.email);
  const cases: [string, number, string][] = [
    [fw["SOC2"].id, fw["SOC2"].clause_count, "CC6.1"],
    [fw["RBI-ITO"].id, fw["RBI-ITO"].clause_count, "8.1"],
    [orgFwId, 2, "VQ-1"],
  ];
  for (const [id, n, ref] of cases) {
    await page.goto(`/frameworks/${id}/soa`);
    await expect(page.getByTestId("soa-row")).toHaveCount(n);
    if (id === orgFwId) {
      await expect(page.getByText("Bank vendor questionnaire").first()).toBeVisible();
      await page.getByRole("switch", { name: "VQ-2 applicable" }).click();
      await page.getByLabel("VQ-2 justification").fill("Fully cloud hosted, no data centre.");
      await page.getByLabel("VQ-2 justification").press("Enter");
      await expect(page.getByTestId("soa-not-applicable")).toHaveText("1");
    }
    await page.getByRole("button", { name: "SoA format" }).click();
    const docx = await download(page, () => page.getByRole("menuitem", { name: "Word (.docx)" }).click());
    const text = await fileText(docx);
    expect(text).toContain(ref);
    if (id === orgFwId) expect(text).toContain("Fully cloud hosted, no data centre.");
    await expect(page.getByRole("status")).toContainText("stored as SoA document v1.0");
  }
});

test("TC-15 Viewer: SoA is read only, download allowed", async ({ page }) => {
  const iso = fw["ISO27001-2022"];
  await uiLogin(page, who.viewer.email);
  await page.goto(`/frameworks/${iso.id}/soa`);
  await expect(page.getByRole("note")).toContainText("View only");
  await expect(page.getByRole("switch", { name: "A.7.11 applicable" })).toBeDisabled();
  await expect(page.getByLabel("A.7.11 justification")).toHaveCount(0);
  await expect(page.getByText(JUST)).toBeVisible();
  await expect(page.getByLabel("A.5.1 implementation")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Export SoA" })).toHaveCount(0);
  const before = await page.getByText(/^(Draft|Published|In approval|Not exported)$/).first().innerText();
  const pdf = await download(page, () => page.getByRole("button", { name: "Download SoA" }).click());
  expect(await fileText(pdf)).toContain(JUST);
  await page.reload();
  await expect(page.getByText(before, { exact: true }).first()).toBeVisible();
});

test("TC-16 No permission: no SoA, readiness report still works", async ({ page }) => {
  const iso = fw["ISO27001-2022"];
  await uiLogin(page, who.noperm.email);
  await page.goto(`/frameworks/${iso.id}`);
  await expect(page.getByTestId("readiness-summary")).toBeVisible();
  await expect(page.getByRole("link", { name: "SoA", exact: true })).toHaveCount(0);
  const pdf = await download(page, () => page.getByRole("button", { name: "Download report" }).click());
  expect(await fileText(pdf)).toContain("A.8.5");
  await page.goto(`/frameworks/${iso.id}/soa`);
  await expect(page.getByTestId("not-allowed")).toBeVisible();
  await expect(page.getByTestId("soa-row")).toHaveCount(0);
});

test("TC-17 Role matrix: templates, report and SoA per role", async ({ page }) => {
  test.setTimeout(120_000);
  const iso = fw["ISO27001-2022"];
  const matrix = [
    { role: "owner", templates: "yes", use: true, soa: "Export SoA" },
    { role: "admin", templates: "yes", use: true, soa: "Export SoA" },
    { role: "editor", templates: "yes", use: true, soa: "Export SoA" },
    { role: "viewer", templates: "view", use: false, soa: "Download SoA" },
    { role: "noperm", templates: "no", use: false, soa: null },
  ] as const;
  for (const m of matrix) {
    await page.context().clearCookies();
    await page.goto("/login");
    await page.evaluate(() => localStorage.clear());
    await uiLogin(page, who[m.role].email);
    await page.goto("/documents?tab=templates");
    if (m.templates === "no") {
      await expect(page.getByTestId("not-allowed"), m.role).toBeVisible();
    } else {
      await expect(page.getByTestId("template-card").first(), m.role).toBeVisible();
      await expect(page.getByRole("note"), m.role).toHaveCount(m.templates === "view" ? 1 : 0);
      await expect(page.getByRole("button", { name: "Use template" }).first(), m.role).toHaveCount(m.use ? 1 : 0);
    }
    await page.goto(`/frameworks/${iso.id}`);
    await expect(page.getByRole("button", { name: "Download report" }), m.role).toBeVisible();
    await expect(page.getByRole("link", { name: "SoA", exact: true }), m.role).toHaveCount(m.soa ? 1 : 0);
    await page.goto(`/frameworks/${iso.id}/soa`);
    if (m.soa) {
      await expect(page.getByRole("button", { name: m.soa }), m.role).toBeVisible();
    } else {
      await expect(page.getByTestId("not-allowed"), m.role).toBeVisible();
    }
  }
});
