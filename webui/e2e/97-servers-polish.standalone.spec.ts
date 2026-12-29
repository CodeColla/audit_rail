import { test, expect, type APIRequestContext, type Page } from "@playwright/test";

/**
 * #97 — Servers & Control tests polish in a real browser: the "All / Servers / Workstations"
 * chips filter on the effective kind, a manual type set in the drawer survives and moves a host
 * between chips, "Create & link asset" fills the asset column, a same-hostname asset is offered
 * as "Link existing", and Control tests "Run all" asks first and then queues every enabled test.
 *
 * The e2e stack has no Fleet, so hosts come from `POST /api/e2e/seed-hosts`
 * (api/routers/e2e_hooks.py, E2E_TEST_HOOKS=1 only): a Linux server, a Windows server and a Mac,
 * with the kinds a sync would detect.
 */

const PASSWORD = "Passw0rdOne";
const auth = (t: string) => ({ Authorization: `Bearer ${t}` });

async function signup(request: APIRequestContext, prefix: string) {
  const stamp = Date.now();
  const email = `${prefix}-${stamp}@example.com`;
  const r = await request.post("/api/auth/signup", {
    data: { full_name: "Servers Admin", email, password: PASSWORD,
            organisation_name: `Servers Polish Org ${stamp}`, gst_number: null },
  });
  expect(r.status(), await r.text()).toBe(201);
  return { email, token: (await r.json()).access_token as string };
}

async function login(page: Page, email: string) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });
}

const row = (page: Page, host: string) => page.getByRole("row").filter({ hasText: host });

test("servers: filter by type, override it, and create & link an asset", async ({ page, request }) => {
  const { email, token } = await signup(request, "servers-polish");
  const seeded = await request.post("/api/e2e/seed-hosts", { headers: auth(token) });
  expect(seeded.status(), await seeded.text()).toBe(200);
  // an asset already named like the Windows server: Create must offer it instead of a duplicate
  const existing = await request.post("/api/assets", { headers: auth(token),
    data: { name: "Windows file server", asset_type: "VIRTUAL", hostname: "e2e-win-srv" } });
  expect(existing.status(), await existing.text()).toBe(201);

  await login(page, email);
  await page.goto("/servers");
  const chips = page.getByTestId("kind-chips");
  await expect(row(page, "e2e-web-01")).toBeVisible();
  await expect(row(page, "e2e-mac-01")).toBeVisible();

  await chips.getByRole("button", { name: /Workstations/ }).click();
  await expect(row(page, "e2e-mac-01")).toBeVisible();
  await expect(row(page, "e2e-web-01")).toHaveCount(0);
  await chips.getByRole("button", { name: /Servers/ }).click();
  await expect(row(page, "e2e-web-01")).toBeVisible();
  await expect(row(page, "e2e-win-srv")).toBeVisible();
  await expect(row(page, "e2e-mac-01")).toHaveCount(0);

  // a manual type in the drawer moves the host to Workstations
  await row(page, "e2e-web-01").click();
  const kind = page.getByTestId("kind-select");
  await expect(kind.locator("option").first()).toHaveText("(auto: Server)");
  await kind.selectOption("WORKSTATION");
  await page.getByTestId("drawer-create-asset").click();
  await expect(page.getByRole("link", { name: /e2e-web-01/ })).toBeVisible();
  await page.keyboard.press("Escape");
  await chips.getByRole("button", { name: /Workstations/ }).click();
  await expect(row(page, "e2e-web-01")).toBeVisible();
  await expect(row(page, "e2e-web-01")).toContainText("Workstation");

  // one click from the table; a same-hostname asset is offered as "Link existing"
  await chips.getByRole("button", { name: /^All/ }).click();
  await row(page, "e2e-win-srv").getByTestId("create-asset").click();
  const offer = row(page, "e2e-win-srv").getByTestId("asset-candidate");
  await expect(offer).toContainText("Windows file server");
  await offer.getByRole("button", { name: "Link existing" }).click();
  await expect(row(page, "e2e-win-srv")).toContainText("Windows file server");

  await row(page, "e2e-mac-01").getByTestId("create-asset").click();
  await expect(row(page, "e2e-mac-01").getByTestId("create-asset")).toHaveCount(0);
  await expect(row(page, "e2e-mac-01")).toContainText("e2e-mac-01");
});

test("control tests: Run all asks first, then queues every enabled test", async ({ page, request }) => {
  const { email, token } = await signup(request, "run-all");
  const list = await request.get("/api/control-tests", { headers: auth(token) });
  expect(list.status()).toBe(200);
  const enabled = (await list.json()).filter((t: { enabled: boolean }) => t.enabled).length;
  expect(enabled).toBeGreaterThan(0);

  await login(page, email);
  await page.goto("/control-tests");
  await page.getByTestId("run-all").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText(`Runs ${enabled} test`);
  await expect(dialog).toContainText("findings and alerts behave as on schedule");
  await page.getByTestId("run-all-confirm").click();
  await expect(page.getByTestId("run-all-queued")).toHaveText(`${enabled} tests queued`);
  // nothing is connected in e2e, so every run lands as "No source"
  await expect(page.getByTestId("control-test-summary").getByRole("button", { name: /No source/ }))
    .toContainText(String(enabled), { timeout: 20_000 });
});
