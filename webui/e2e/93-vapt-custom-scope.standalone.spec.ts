import { test, expect } from "@playwright/test";

/**
 * #93 — custom VAPT scan scope in a real browser: the "Custom / handpick templates" card opens
 * the template picker, a whole tag group and a single template are selected, the selected count
 * comes from the scanner, and the scan detail shows exactly that scope.
 *
 * The e2e stack has no audit-rail-vapt container, so the API is pointed at the in-process fake
 * runner of `POST /api/e2e/fake-vapt-runner` (api/routers/e2e_hooks.py, E2E_TEST_HOOKS=1 only):
 * six templates, jobs that stay RUNNING, nothing ever scanned.
 */

const PASSWORD = "Passw0rdOne";
const auth = (t: string) => ({ Authorization: `Bearer ${t}` });

test("an admin handpicks templates for a custom scan and sees the scope on the scan", async ({ page, request }) => {
  const stamp = Date.now();
  const email = `vapt-custom-${stamp}@example.com`;
  const signup = await request.post("/api/auth/signup", {
    data: { full_name: "Scope Admin", email, password: PASSWORD,
            organisation_name: `Custom Scope Org ${stamp}`, gst_number: null },
  });
  expect(signup.status(), await signup.text()).toBe(201);
  const token = (await signup.json()).access_token as string;

  expect((await request.post("/api/e2e/fake-vapt-runner", { headers: auth(token) })).status()).toBe(200);
  const enable = await request.post("/api/vulnerabilities/vapt/enable", { headers: auth(token) });
  expect(enable.status(), await enable.text()).toBe(201);
  const target = await request.post("/api/vulnerabilities/targets", { headers: auth(token),
    data: { name: "Lab web", kind: "HOST", value: "lab.example.test", authorised: true } });
  expect(target.status(), await target.text()).toBe(201);

  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });

  await page.goto("/vulnerabilities?tab=scans");
  await page.getByRole("button", { name: "Start scan" }).click();
  await page.getByTestId("profile-custom").click();
  const picker = page.getByTestId("template-picker");
  await expect(picker).toBeVisible();
  await expect(page.getByTestId("picker-exclusions")).toContainText("excluded by design");
  await expect(page.getByTestId("picker-row")).toHaveCount(6);

  // a whole tag group
  await page.getByTestId("picker-tag").fill("tls");
  await expect(page.getByTestId("picker-row")).toHaveCount(2);
  await page.getByTestId("picker-add-tag").click();
  await expect(page.getByTestId("chip-tag")).toHaveText(/tag: tls/);

  // and one template, found by keyword
  await page.getByTestId("picker-tag").fill("");
  await page.getByTestId("picker-search").fill("grafana");
  await expect(page.getByTestId("picker-row")).toHaveCount(1);
  await page.getByLabel("Select grafana-panel").check();
  await expect(page.getByTestId("chip-template")).toHaveText(/grafana-panel/);
  await expect(page.getByTestId("picker-count")).toContainText("3 templates");

  await page.getByRole("dialog").getByText("lab.example.test").click();
  await page.getByTestId("start-scan-submit").click();

  await expect(page).toHaveURL(/\/vulnerabilities\/scans\//);
  const scope = page.getByTestId("scan-scope");
  await expect(scope).toContainText("tls");
  await expect(scope).toContainText("grafana-panel");
  await expect(page.getByTestId("scan-scope-resolved")).toHaveText("3");
  await expect(page.getByText("Custom (handpicked templates)", { exact: false }).first()).toBeVisible();
});

/**
 * #95 smoke (PLAN §7: #95 is covered in pytest, plus this rules-tab smoke). A synthetic naabu
 * import (198.51.100.46 is a documentation-range IP, never a real host) puts port 22 on the
 * internet: the register shows the effective grade with "↑ from INFO", the drawer explains it,
 * and the Severity rules tab lists the built-ins and previews a re-grade.
 */
test("a sensitive port on the internet is graded in context and the rules tab explains it", async ({ page, request }) => {
  const stamp = Date.now();
  const email = `vapt-severity-${stamp}@example.com`;
  const signup = await request.post("/api/auth/signup", {
    data: { full_name: "Severity Admin", email, password: PASSWORD,
            organisation_name: `Severity Org ${stamp}`, gst_number: null },
  });
  expect(signup.status(), await signup.text()).toBe(201);
  const token = (await signup.json()).access_token as string;
  const naabu = Buffer.from(`${JSON.stringify({ host: "198.51.100.46", ip: "198.51.100.46", port: 22 })}\n`);
  const imp = await request.post("/api/vulnerabilities/imports", { headers: auth(token),
    multipart: { format: "naabu", file: { name: "ports.jsonl", mimeType: "application/json", buffer: naabu } } });
  expect(imp.status(), await imp.text()).toBe(201);

  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });

  await page.goto("/vulnerabilities");
  await expect(page.getByTestId("sev-from").first()).toHaveText("↑ from INFO");
  await page.getByText("Open port 22/tcp").click();
  const card = page.getByTestId("severity-card");
  await expect(card).toContainText("Sensitive port reachable from the internet");
  await expect(card).toContainText("Scanner said INFO");

  await page.goto("/vulnerabilities?tab=rules");
  await expect(page.getByTestId("severity-rule-row")).toHaveCount(7);
  await page.getByTestId("regrade-open").click();
  await expect(page.getByTestId("severity-preview")).toContainText("0 of 1 open vulnerability would change grade");
});
