import { test, expect, type APIRequestContext, type Page } from "@playwright/test";

/**
 * #92 — a custom Fleet / osquery check in a real browser: Control tests → "New custom check",
 * the Windows lockout-threshold template, live validation, a linked control, save; the check is
 * then a row in Control tests and its page shows the read-only query, version history and the
 * bundled-Fleet push state. The guardrails refuse a curl query in "Write SQL".
 *
 * Self-contained (signs up its own organisation). The e2e stack has no bundled Fleet, so the
 * push stays pending and a run is honestly "Skipped". Seeding per-host results needs an
 * /api/e2e hook that writes host_check_results for a custom.<slug> key; #92 deliberately adds
 * none, so that part is `test.fixme` until one exists.
 */

const PASSWORD = "Passw0rdOne";

async function signup(request: APIRequestContext) {
  const stamp = Date.now();
  const email = `custom92-${stamp}@example.com`;
  const r = await request.post("/api/auth/signup", {
    data: { full_name: "Custom Check Admin", email, password: PASSWORD,
            organisation_name: `Custom Checks Org ${stamp}`, gst_number: null },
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

test("build a lockout-threshold check from a template and link a control", async ({ page, request }) => {
  const { email } = await signup(request);
  await login(page, email);
  await page.goto("/control-tests");

  await page.getByTestId("new-custom-check").click();
  const builder = page.getByTestId("custom-check-builder");
  await expect(builder).toContainText("passes on a host when the query returns at least one row");

  // 1 → 2: the template, with live validation of its parameter
  await builder.getByTestId("tpl-windows_lockout_threshold").click();
  const attempts = builder.getByLabel("Lock after at most (failed attempts)");
  await attempts.fill("0");
  await expect(builder.getByTestId("custom-problems")).toContainText("between 1 and 50");
  await expect(builder.getByTestId("custom-next")).toBeDisabled();
  await attempts.fill("5");
  await expect(builder.getByTestId("custom-query")).toContainText("BETWEEN 1 AND 5");
  await builder.getByTestId("custom-next").click();

  // 3: the template filled the name and the OS; link one control
  await expect(builder.getByLabel("Name")).toHaveValue(/at most 5 failed logins/);
  await expect(builder.getByRole("checkbox", { name: "Windows" })).toBeChecked();
  await builder.getByTestId("custom-add-control").click();
  const picker = builder.getByTestId("custom-control-picker");
  const option = picker.locator("button").filter({ has: page.locator("span.font-mono") }).first();
  await expect(option).toBeVisible();
  const code = (await option.locator("span.font-mono").innerText()).trim();
  await option.click();
  await expect(builder.getByTestId("custom-linked-control")).toHaveText(code);
  await builder.getByTestId("custom-next").click();

  // 4: review, save — the push fails (no bundled Fleet here), the check is still created
  await expect(builder).toContainText("Windows");
  await expect(builder).toContainText(code);
  await builder.getByTestId("custom-save").click();
  await expect(page).toHaveURL(/\/control-tests\/[0-9a-f-]{36}$/, { timeout: 15_000 });

  const panel = page.getByTestId("custom-check-panel");
  await expect(panel).toBeVisible();
  await expect(page.getByTestId("custom-query-view")).toContainText("security_profile_info");
  await expect(page.getByText("Push pending")).toBeVisible();
  await expect(page.getByText("no longer in AuditRail's catalogue")).toHaveCount(0);
  await page.getByRole("button", { name: /History/ }).click();
  await expect(page.getByTestId("custom-version")).toHaveCount(1);
  await page.keyboard.press("Escape");

  await page.getByRole("button", { name: "Run now" }).click();
  await expect(page.getByText("Skipped").first()).toBeVisible({ timeout: 15_000 });

  // in the Control tests list, with its linked control
  await page.goto("/control-tests");
  const row = page.getByRole("row").filter({ hasText: "at most 5 failed logins" });
  await expect(row).toContainText("Custom check");
  await expect(row).toContainText(code);
});

test("the guardrails refuse a network query in Write SQL", async ({ page, request }) => {
  const { email } = await signup(request);
  await login(page, email);
  await page.goto("/control-tests");
  await page.getByTestId("new-custom-check").click();
  const builder = page.getByTestId("custom-check-builder");
  await builder.getByTestId("tpl-sql").click();
  await builder.getByTestId("custom-sql").fill("SELECT * FROM curl WHERE url = 'http://198.51.100.7/'");
  await expect(builder.getByTestId("custom-problems")).toContainText("curl");
  await expect(builder.getByTestId("custom-next")).toBeDisabled();
  await builder.getByTestId("custom-sql").fill("SELECT 1 FROM users WHERE uid = 0");
  await expect(builder.getByTestId("custom-query")).toContainText("SELECT 1 FROM users");
});

// Needs an E2E_TEST_HOOKS-only route that writes host_check_results for custom.<slug>; #92 adds
// no /api/e2e hook (out of scope by the issue's rules).
test.fixme("a seeded host result shows as Pass / Fail in Control tests and the server drawer", async () => {});
