import { test, expect, APIRequestContext, Page } from "@playwright/test";

/**
 * #48 — after rebuilding v_evidence_freshness (db/migrations/48), the evidence and freshness
 * screens still work. No UI change in this issue: this is a smoke of the screens that show
 * evidence status, on an organisation of its own.
 *   - the Evidence list shows each item's freshness (expired / expiring / valid / no_expiry)
 *   - an item's detail page shows its "valid until" date
 *   - the dashboard's "Evidence expiring" queue lists the expired and expiring items only
 *   - a task-completion upload (evidence.source_task_run_id set) stays out of the Evidence list
 */

const PASSWORD = "Passw0rdOne";
const stamp = Date.now();
const auth = (t: string) => ({ Authorization: `Bearer ${t}` });

function isoDay(offsetDays: number) {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() + offsetDays);
  return d.toISOString().slice(0, 10);
}

const ITEMS = [
  { title: `Expired VAPT ${stamp}`, valid_until: isoDay(-10), status: "expired" },
  { title: `Expiring ISO cert ${stamp}`, valid_until: isoDay(30), status: "expiring" },
  { title: `Valid SOC2 ${stamp}`, valid_until: isoDay(365), status: "valid" },
  { title: `Undated policy ${stamp}`, valid_until: "", status: "no_expiry" },
];
const TASK_UPLOAD = `Task completion upload ${stamp}`;

let token = "";
let email = "";
const ids: Record<string, string> = {};

async function upload(request: APIRequestContext, title: string, valid_until: string,
                      extra: Record<string, string> = {}) {
  const multipart: Record<string, any> = {
    title, evidence_type: "report", ...extra,
    file: { name: "proof.txt", mimeType: "text/plain", buffer: Buffer.from(`proof ${title}`) },
  };
  if (valid_until) multipart.valid_until = valid_until;
  const r = await request.post("/api/evidence", { headers: auth(token), multipart });
  expect(r.status(), await r.text()).toBe(201);
  return (await r.json()).id as string;
}

async function uiLogin(page: Page) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/);
}

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => {
  email = `fresh-${stamp}@example.com`;
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Freshness Owner", email, password: PASSWORD,
    organisation_name: `Freshness Org ${stamp}`, gst_number: null } });
  expect(s.status(), await s.text()).toBe(201);
  token = (await s.json()).access_token;
  for (const it of ITEMS) ids[it.status] = await upload(request, it.title, it.valid_until);

  // A task-completion upload: the column the old view was missing.
  const t = await request.post("/api/tasks", { headers: auth(token), data: {
    title: `Freshness task ${stamp}`, frequency: "MONTHLY", interval_count: 1, next_due_at: isoDay(5) } });
  expect(t.status(), await t.text()).toBe(201);
  const runs = await request.get(`/api/tasks/${(await t.json()).id}`, { headers: auth(token) });
  expect(runs.status(), await runs.text()).toBe(200);
  const body = await runs.json();
  const runId = (body.runs ?? body.task_runs ?? [])[0]?.id;
  expect(runId, JSON.stringify(body).slice(0, 400)).toBeTruthy();
  await upload(request, TASK_UPLOAD, isoDay(-1), { source_task_run_id: runId });
});

test("API: list carries a status for each item and hides the task-completion upload", async ({ request }) => {
  const r = await request.get("/api/evidence", { headers: auth(token) });
  expect(r.status()).toBe(200);
  const rows: any[] = await r.json();
  for (const it of ITEMS) {
    expect(rows.find((e) => e.title === it.title)?.status, it.title).toBe(it.status);
  }
  expect(rows.some((e) => e.title === TASK_UPLOAD)).toBe(false);
  const soon = await request.get("/api/evidence?expiring=true", { headers: auth(token) });
  expect(((await soon.json()) as any[]).map((e) => e.status).sort()).toEqual(["expired", "expiring"]);
});

test("Evidence list shows each item's freshness", async ({ page }) => {
  await uiLogin(page);
  await page.goto("/evidence");
  await expect(page.getByRole("heading", { name: "Evidence", exact: true })).toBeVisible();
  for (const it of ITEMS) {
    const row = page.getByRole("row").filter({ hasText: it.title });
    await expect(row).toHaveCount(1);
    await expect(row).toContainText(it.status);
  }
  await expect(page.getByText(TASK_UPLOAD)).toHaveCount(0);
});

test("Evidence detail shows the valid-until date", async ({ page }) => {
  await uiLogin(page);
  const it = ITEMS[1];
  await page.goto(`/evidence/view/${ids[it.status]}`);
  await expect(page.getByRole("heading", { name: it.title })).toBeVisible();
  await expect(page.getByText(it.valid_until).first()).toBeVisible();
});

test("Dashboard queues the expired and expiring evidence only", async ({ page }) => {
  await uiLogin(page);
  await page.goto("/");
  await expect(page.getByText("Evidence freshness")).toBeVisible();
  const queue = page.locator("div").filter({ has: page.getByRole("heading", { name: /Evidence expiring/ }) }).last();
  await expect(queue).toContainText(ITEMS[0].title);
  await expect(queue).toContainText(ITEMS[1].title);
  await expect(queue).not.toContainText(ITEMS[2].title);
  await expect(queue).not.toContainText(ITEMS[3].title);
});
