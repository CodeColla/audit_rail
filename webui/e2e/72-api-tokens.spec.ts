import { test, expect, Page } from "@playwright/test";

/**
 * #27 — API tokens: create (copy once), use, revoke. Self-contained: each run signs up its own
 * organisation, so it does not depend on the seeded login that the other specs use. Run it with
 * --no-deps so the seeded-login setup project is skipped.
 */

test.use({ storageState: { cookies: [], origins: [] } });

const uniq = () => Math.random().toString(36).slice(2, 8);

// A GSTIN with a valid check character (the same GSTN algorithm as api/domain/gstin.py) and a
// random PAN, so every run signs up a distinct organisation.
const ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
function gstin(): string {
  const letters = Array.from({ length: 5 }, () => String.fromCharCode(65 + Math.floor(Math.random() * 26))).join("");
  const digits = String(Math.floor(Math.random() * 10000)).padStart(4, "0");
  const base = `27${letters}${digits}F1Z`;
  let total = 0;
  [...base].forEach((ch, i) => {
    const product = ALPHABET.indexOf(ch) * (i % 2 ? 2 : 1);
    total += Math.floor(product / 36) + (product % 36);
  });
  return base + ALPHABET[(36 - (total % 36)) % 36];
}

async function signIn(page: Page) {
  const email = `tokens-${uniq()}@example.com`;
  const r = await page.request.post("/api/auth/signup", {
    data: {
      full_name: "Token Owner", email, password: "Passw0rdOne",
      organisation_name: `Token Org ${uniq()}`, gst_number: gstin(),
    },
  });
  expect(r.status(), await r.text()).toBe(201);
  const { access_token } = await r.json();
  const me = await (await page.request.get("/api/auth/me", {
    headers: { Authorization: `Bearer ${access_token}` },
  })).json();
  await page.goto("/login");
  await page.evaluate(([tok, user]) => {
    localStorage.setItem("ar_token", tok);
    localStorage.setItem("ar_user", user);
  }, [access_token, JSON.stringify(me)]);
}

test("create a scoped token, copy it once, use it, revoke it", async ({ page }) => {
  await signIn(page);
  await page.goto("/admin/api-tokens");
  await expect(page.getByRole("heading", { name: "API tokens" })).toBeVisible();

  await page.getByRole("button", { name: /New token/ }).click();
  await page.getByLabel("Name").fill("GitHub evidence sync");
  await page.getByLabel("Risks View").check();

  const create = page.getByRole("button", { name: "Create token" });
  await expect(create).toBeEnabled();
  await create.click();

  // the raw value is shown once, in the dialog
  const tokenBox = page.getByRole("textbox", { name: "New API token" });
  await expect(tokenBox).toHaveValue(/^ar_live_/);
  const raw = await tokenBox.inputValue();
  await expect(page.getByText(/shown only once/)).toBeVisible();

  await page.getByRole("button", { name: "Done" }).click();

  // the list shows the token by name and prefix, never the raw value
  const row = page.getByRole("row", { name: /GitHub evidence sync/ });
  await expect(row).toBeVisible();
  await expect(row).toContainText("active");
  await expect(row).toContainText(raw.slice(0, 16));
  await expect(page.getByText(raw)).toHaveCount(0);

  // the token works on its granted module and is refused elsewhere
  const ok = await page.request.get("/api/risks", { headers: { Authorization: `Bearer ${raw}` } });
  expect(ok.status()).toBe(200);
  const denied = await page.request.get("/api/assets", { headers: { Authorization: `Bearer ${raw}` } });
  expect(denied.status()).toBe(403);

  // revoke: confirm, then the row shows revoked and the token is refused
  page.once("dialog", (d) => d.accept());
  await row.getByRole("button", { name: "Revoke" }).click();
  await expect(row).toContainText("revoked");
  const after = await page.request.get("/api/risks", { headers: { Authorization: `Bearer ${raw}` } });
  expect(after.status()).toBe(401);
});

test("a token needs a name and at least one permission", async ({ page }) => {
  await signIn(page);
  await page.goto("/admin/api-tokens");
  await page.getByRole("button", { name: /New token/ }).click();
  const create = page.getByRole("button", { name: "Create token" });
  await expect(create).toBeDisabled();
  await page.getByLabel("Name").fill("No grants yet");
  await expect(create).toBeDisabled();
});
