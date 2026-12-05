import { test, expect } from "@playwright/test";
import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";

/**
 * #30 — outbound webhooks, end to end in a real browser.
 *
 * Signs up a fresh organisation (so nothing depends on seeded data), logs in through the
 * form, creates an endpoint in Admin → Webhooks, copies the one-time secret, sends a test
 * ping to a receiver hosted by this test, and verifies the HMAC signature the receiver got.
 */

const PASSWORD = "Passw0rdOne";

test("admin creates a webhook endpoint, sees the secret once, and a signed test ping arrives", async ({ page, request }) => {
  const received: { headers: http.IncomingHttpHeaders; body: string }[] = [];
  const receiver = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      received.push({ headers: req.headers, body });
      res.writeHead(200).end("ok");
    });
  });
  await new Promise<void>((r) => receiver.listen(0, "127.0.0.1", () => r()));
  const url = `http://127.0.0.1:${(receiver.address() as AddressInfo).port}/hook`;

  try {
    const email = `webhooks-${Date.now()}@example.com`;
    const signup = await request.post("/api/auth/signup", {
      data: { full_name: "Webhook Admin", email, password: PASSWORD,
              organisation_name: `Webhook Org ${Date.now()}`, gst_number: null },
    });
    expect(signup.status(), await signup.text()).toBe(201);

    await page.goto("/login");
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(PASSWORD);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });

    await page.goto("/admin");
    await expect(page.getByTestId("webhooks-section")).toBeVisible();

    await page.getByTestId("webhook-add").click();
    await page.getByTestId("webhook-url").fill(url);
    await page.getByTestId("webhook-description").fill("playwright receiver");
    await page.getByTestId("webhook-event-task.completed").check();
    await page.getByTestId("webhook-create").click();

    const secretEl = page.getByTestId("webhook-secret");
    await expect(secretEl).toBeVisible();
    const secret = (await secretEl.textContent())?.trim() ?? "";
    expect(secret.length).toBeGreaterThanOrEqual(32);

    await page.getByTestId("webhook-secret-done").click();
    await expect(page.getByTestId("webhook-secret")).toHaveCount(0);
    await expect(page.getByTestId("webhook-row")).toContainText(url);

    await page.getByTestId("webhook-ping").click();
    await expect(page.getByTestId("webhook-notice")).toContainText("Test ping accepted (HTTP 200)");

    expect(received.length).toBe(1);
    const hit = received[0];
    const expected = "sha256=" + crypto.createHmac("sha256", secret).update(hit.body).digest("hex");
    expect(hit.headers["x-auditrail-signature"]).toBe(expected);
    expect(JSON.parse(hit.body).type).toBe("webhook.test");

    await expect(page.getByTestId("webhook-delivery-row").first()).toContainText("webhook.test");
  } finally {
    receiver.close();
  }
});
