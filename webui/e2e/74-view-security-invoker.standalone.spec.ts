import { test, expect, APIRequestContext, Page } from "@playwright/test";

/**
 * #55 — the 10 remaining tenant views became `security_invoker` (db/migrations/55). No UI
 * change: this is a smoke of the screens that read those views or sit next to them, on two
 * organisations of its own, as every role. Organisation B's records must never show in A.
 *   - document coverage (v_document_coverage / v_document_expected_signers /
 *     v_people_effective_state): counts and names are A's active people only
 *   - People: A's people, the leaver shown Inactive, nobody from B
 *   - Dashboard "needs attention": A's expiring evidence only
 *   - Activity log, Controls and Audits screens load for the role
 *   - API: each role gets A's coverage; B's document is 404 from A, and A's from B
 */

const PASSWORD = "Passw0rdOne";
const stamp = Date.now();
const auth = (t: string) => ({ Authorization: `Bearer ${t}` });

function isoDay(offsetDays: number) {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() + offsetDays);
  return d.toISOString().slice(0, 10);
}

type Org = { token: string; email: string; docId: string; people: string[]; cert: string };
const A: Org = { token: "", email: "", docId: "", people: [], cert: `Alpha cert ${stamp}` };
const B: Org = { token: "", email: "", docId: "", people: [], cert: `Bravo cert ${stamp}` };
const LEAVER = `Alpha Leaver ${stamp}`;
const ROLES = ["Super Admin", "Admin", "Editor", "Viewer"] as const;
const logins: Record<string, { email: string; token: string }> = {};
let expectedA = 0;

async function ok(r: Awaited<ReturnType<APIRequestContext["get"]>>, status?: number) {
  if (status) expect(r.status(), await r.text()).toBe(status);
  else expect(r.ok(), `${r.status()} ${await r.text()}`).toBe(true);
  return r.json();
}

async function signup(request: APIRequestContext, org: Org, label: string) {
  org.email = `${label.toLowerCase()}-${stamp}@example.com`;
  const s = await ok(await request.post("/api/auth/signup", { data: {
    full_name: `${label} Owner`, email: org.email, password: PASSWORD,
    organisation_name: `${label} Org ${stamp}`, gst_number: null } }), 201);
  org.token = s.access_token;
}

async function person(request: APIRequestContext, org: Org, full_name: string, extra = {}) {
  const p = await ok(await request.post("/api/people", { headers: auth(org.token), data: {
    full_name, email: `${full_name.toLowerCase().replace(/\W+/g, ".")}@example.com`,
    department: "Ops", ...extra } }), 201);
  return p.id as string;
}

async function publishedPolicy(request: APIRequestContext, org: Org, title: string, owner: string) {
  const h = { headers: auth(org.token) };
  const d = await ok(await request.post("/api/documents", { ...h, data: {
    title, owner_person_id: owner, document_type: "POLICY", content: "# Policy\n\nBe careful." } }), 201);
  const sub = await ok(await request.post(`/api/documents/${d.id}/versions/${d.version_id}/submit`,
    { ...h, data: { threshold_required: 1, approver_person_ids: [owner] } }));
  await ok(await request.post(`/api/documents/approvals/${sub.approval_id}/decide`,
    { ...h, data: { approver_person_id: owner, state: "APPROVED" } }));
  await ok(await request.post(`/api/documents/${d.id}/versions/${d.version_id}/publish`, h));
  await ok(await request.post(`/api/documents/${d.id}/audiences`,
    { ...h, data: { rules: [{ rule: "ALL_EMPLOYEES" }] } }));
  return d.id as string;
}

async function expiringCert(request: APIRequestContext, org: Org) {
  await ok(await request.post("/api/evidence", { headers: auth(org.token), multipart: {
    title: org.cert, evidence_type: "report", valid_until: isoDay(20),
    file: { name: "cert.txt", mimeType: "text/plain", buffer: Buffer.from(org.cert) } } }), 201);
}

async function loginFor(request: APIRequestContext, role: string) {
  // A person in A, given a login with this role through an invite link they accept.
  const roles: any[] = await ok(await request.get("/api/roles", { headers: auth(A.token) }));
  const roleId = roles.find((r) => r.name === role)?.id;
  expect(roleId, role).toBeTruthy();
  const name = `Alpha ${role} ${stamp}`;
  const pid = await person(request, A, name);
  const inv = await ok(await request.post(`/api/people/${pid}/invite`,
    { headers: auth(A.token), data: { role_id: roleId } }), 201);
  const acc = await ok(await request.post("/api/auth/accept-invite",
    { data: { token: inv.token, password: PASSWORD } }));
  A.people.push(name);
  return { email: `${name.toLowerCase().replace(/\W+/g, ".")}@example.com`, token: acc.access_token };
}

async function uiLogin(page: Page, email: string) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/);
}

async function noneOf(page: Page, names: string[]) {
  for (const n of names) await expect(page.getByText(n)).toHaveCount(0);
}

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => {
  test.setTimeout(90_000);
  await signup(request, A, "Alpha");
  await signup(request, B, "Bravo");
  A.people = [`Alpha Ann ${stamp}`, `Alpha Ben ${stamp}`];
  B.people = [`Bravo Bea ${stamp}`, `Bravo Bob ${stamp}`];
  const ownerA = await person(request, A, A.people[0]);
  await person(request, A, A.people[1]);
  await person(request, A, LEAVER, { contract_end_date: isoDay(-30) });
  const ownerB = await person(request, B, B.people[0]);
  await person(request, B, B.people[1]);
  logins["Super Admin"] = { email: A.email, token: A.token };
  for (const role of ["Admin", "Editor", "Viewer"]) logins[role] = await loginFor(request, role);
  A.docId = await publishedPolicy(request, A, `Alpha AUP ${stamp}`, ownerA);
  B.docId = await publishedPolicy(request, B, `Bravo AUP ${stamp}`, ownerB);
  await expiringCert(request, A);
  await expiringCert(request, B);
  const active: any[] = await ok(await request.get("/api/people?state=ACTIVE", { headers: auth(A.token) }));
  expectedA = active.length;
});

test("API: coverage counts only the organisation's own active people", async ({ request }) => {
  const cov = await ok(await request.get(`/api/documents/${A.docId}/coverage`, { headers: auth(A.token) }));
  // signup owner + Ann + Ben + three role logins; the leaver and B's people never count
  expect(expectedA).toBe(6);
  expect([cov.expected, cov.signed, cov.outstanding, cov.coverage_pct]).toEqual([expectedA, 0, expectedA, 0]);
  const names: string[] = cov.people.map((p: any) => p.full_name);
  for (const n of A.people) expect(names).toContain(n);
  for (const n of [LEAVER, ...B.people]) expect(names).not.toContain(n);
  const covB = await ok(await request.get(`/api/documents/${B.docId}/coverage`, { headers: auth(B.token) }));
  expect(covB.expected).toBe(3);                      // B's owner + Bea + Bob
  expect((await request.get(`/api/documents/${A.docId}/coverage`, { headers: auth(B.token) })).status()).toBe(404);
});

for (const role of ROLES) {
  test.describe(`as ${role}`, () => {
    test("API: coverage of A's document, and B's document is not found", async ({ request }) => {
      const h = { headers: auth(logins[role].token) };
      const cov = await ok(await request.get(`/api/documents/${A.docId}/coverage`, h));
      expect(cov.expected).toBe(expectedA);
      expect(cov.people.map((p: any) => p.full_name)).not.toContain(B.people[0]);
      expect((await request.get(`/api/documents/${B.docId}/coverage`, h)).status()).toBe(404);
    });

    test("Document Attest tab shows A's coverage and A's people only", async ({ page }) => {
      await uiLogin(page, logins[role].email);
      await page.goto(`/documents/${A.docId}`);
      await page.getByRole("button", { name: "Compliance", exact: true }).click();
      const panel = page.getByRole("complementary", { name: "Compliance" });
      await panel.getByRole("button", { name: "Attest", exact: true }).click();
      await expect(panel.getByText(`0 of ${expectedA} signed`)).toBeVisible();
      // scoped to the panel: the signed-in person's own name is also in the header
      for (const n of A.people) await expect(panel.getByText(n, { exact: true })).toBeVisible();
      await noneOf(page, [LEAVER, ...B.people]);
    });

    test("People shows A's people, the leaver as Inactive, nobody from B", async ({ page }) => {
      await uiLogin(page, logins[role].email);
      await page.goto("/people");
      await expect(page.getByRole("heading", { name: "People", exact: true })).toBeVisible();
      for (const n of A.people) await expect(page.getByRole("row").filter({ hasText: n })).toHaveCount(1);
      await expect(page.getByRole("row").filter({ hasText: LEAVER })).toContainText("Inactive");
      await noneOf(page, B.people);
    });

    test("Dashboard queues A's expiring evidence, not B's", async ({ page }) => {
      await uiLogin(page, logins[role].email);
      await page.goto("/");
      await expect(page.getByRole("heading", { name: "Needs attention" })).toBeVisible();
      await expect(page.getByText(A.cert)).toBeVisible();
      await expect(page.getByText(B.cert)).toHaveCount(0);
    });

    test("Activity log, Controls and Audits load without B's records", async ({ page }) => {
      await uiLogin(page, logins[role].email);
      await page.goto("/reports");
      await expect(page.getByRole("heading", { name: "Activity log" })).toBeVisible();
      await page.getByLabel("Action").fill("person.invited");      // exact match
      await page.getByRole("button", { name: "Apply filters" }).click();
      await expect(page.getByText("person.invited")).toHaveCount(3); // A's three role logins
      await noneOf(page, [...B.people, `Bravo Owner`]);
      await page.goto("/controls");
      await expect(page.locator("header").getByTestId("page-title")).toHaveText("Controls");
      await page.goto("/audits");
      await expect(page.locator("header").getByTestId("page-title")).toHaveText("Audits");
    });
  });
}
