import { test, expect, type APIRequestContext } from "@playwright/test";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * #23 — the API refuses to start with a public JWT_SECRET, and a stack running a real one still
 * serves member logins and guest-auditor links.
 *
 * Self-contained: signs up its own organisation and imports its own checklist, so it needs no
 * seeded database. The forged-token checks re-sign a genuine token with the public default; the
 * stack under test must reject it, which only holds if it is NOT running the default.
 */

const PUBLIC_DEFAULT = "dev-only-insecure-secret-change-me";
const PASSWORD = "Passw0rdOne";
const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const CHECKLIST = path.join(REPO, "webui", "e2e", "fixtures", "mini-bank-checklist.csv");

const b64url = (b: Buffer | string) => Buffer.from(b).toString("base64url");

/** The same header and claims as `token`, signed with `secret` instead of the server's. */
function resign(token: string, secret: string): string {
  const [header, payload] = token.split(".");
  const sig = crypto.createHmac("sha256", secret).update(`${header}.${payload}`).digest();
  return `${header}.${payload}.${b64url(sig)}`;
}

async function signUp(request: APIRequestContext, tag: string) {
  const email = `jwt23-${tag}@example.com`;
  const r = await request.post("/api/auth/signup", {
    data: { full_name: "JWT Admin", email, password: PASSWORD,
            organisation_name: `JWT Org ${tag}`, gst_number: null },
  });
  expect(r.status(), await r.text()).toBe(201);
  return { email, token: (await r.json()).access_token as string };
}

test("a member logs in through the form, stays signed in, and a default-signed token is refused", async ({ page, request }) => {
  const tag = `${Date.now()}`;
  const { email } = await signUp(request, tag);

  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });

  await page.reload();
  await expect(page).not.toHaveURL(/\/login/);
  const token = await page.evaluate(() => localStorage.getItem("ar_token"));
  expect(token).toBeTruthy();

  const me = await request.get("/api/auth/me", { headers: { Authorization: `Bearer ${token}` } });
  expect(me.status()).toBe(200);
  expect((await me.json()).email).toBe(email);

  const forged = resign(token!, PUBLIC_DEFAULT);
  const bad = await request.get("/api/auth/me", { headers: { Authorization: `Bearer ${forged}` } });
  expect(bad.status()).toBe(401);

  // The browser holding a forged token is sent back to the login page.
  await page.evaluate((t) => localStorage.setItem("ar_token", t), forged);
  await page.goto("/");
  await expect(page).toHaveURL(/\/login/, { timeout: 15_000 });
});

test("a guest auditor link opens the portal, and a default-signed guest token is refused", async ({ browser, request }) => {
  const tag = `${Date.now()}`;
  const { token } = await signUp(request, tag);
  const h = { Authorization: `Bearer ${token}` };
  const csv = { name: "mini-bank-checklist.csv", mimeType: "text/csv",
                buffer: fs.readFileSync(CHECKLIST) };

  const preview = await request.post("/api/templates/import/preview", { headers: h, multipart: { file: csv } });
  expect(preview.ok(), await preview.text()).toBeTruthy();
  const imported = await request.post("/api/templates/import", {
    headers: h,
    multipart: { bank_name: `JWT Bank ${tag}`, rows: JSON.stringify((await preview.json()).rows), file: csv },
  });
  expect(imported.status(), await imported.text()).toBe(201);
  const templateId = (await imported.json()).template_id;

  const a = await request.post("/api/assessments", {
    headers: h, data: { template_id: templateId, title: `JWT audit ${tag}` } });
  expect(a.ok(), await a.text()).toBeTruthy();
  const aid = (await a.json()).id;

  const inv = await request.post(`/api/assessments/${aid}/guests`, {
    headers: h, data: { email: `auditor-${tag}@bank.example`, full_name: "A. Auditor",
                        firm: "Example LLP", expires_at: "2027-12-31" } });
  expect(inv.status(), await inv.text()).toBe(201);
  const guestToken = (await inv.json()).access_token as string;

  const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  try {
    const page = await ctx.newPage();
    await page.goto(`/auditor?token=${guestToken}`);
    await expect(page.getByText(/You are reviewing/)).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText(`JWT audit ${tag}`).first()).toBeVisible();

    const forged = resign(guestToken, PUBLIC_DEFAULT);
    const real = await ctx.request.get(`/api/assessments/${aid}`, { headers: { Authorization: `Bearer ${guestToken}` } });
    expect(real.status()).toBe(200);
    const bad = await ctx.request.get(`/api/assessments/${aid}`, { headers: { Authorization: `Bearer ${forged}` } });
    expect(bad.status()).toBe(401);
  } finally {
    await ctx.close();
  }
});

async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
      const port = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(port));
    });
  });
}

function accepts(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const sock = net.connect({ port, host: "127.0.0.1" });
    sock.setTimeout(200);
    sock.once("connect", () => { sock.destroy(); resolve(true); });
    sock.once("error", () => resolve(false));
    sock.once("timeout", () => { sock.destroy(); resolve(false); });
  });
}

for (const secret of [PUBLIC_DEFAULT, ""]) {
  test(`the API refuses to start with ${secret ? "the public default" : "an empty"} JWT_SECRET and never opens its port`, async () => {
    const port = await freePort();
    const proc = spawn(path.join(REPO, ".venv", "bin", "python"),
      ["-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", String(port)],
      { cwd: REPO, env: { ...process.env, JWT_SECRET: secret, SCHEDULER_ENABLED: "false",
                          E2E_TEST_HOOKS: "" } });
    let output = "";
    proc.stdout.on("data", (d) => (output += d));
    proc.stderr.on("data", (d) => (output += d));
    const exited = new Promise<number | null>((r) => proc.once("exit", (code) => r(code)));

    let bound = false;
    let code: number | null | undefined;
    const deadline = Date.now() + 25_000;
    while (code === undefined && Date.now() < deadline) {
      bound = bound || (await accepts(port));
      code = await Promise.race([exited, new Promise<undefined>((r) => setTimeout(() => r(undefined), 100))]);
    }
    if (code === undefined) proc.kill();

    expect(code, output).toBe(3);
    expect(bound).toBe(false);
    expect(output).toContain("so the API will not start");
    expect(output).toContain("JWT_SECRET=$(openssl rand -hex 32)");
    expect(output).toContain("Application startup failed");
    if (secret) expect(output).not.toContain(secret);
  });
}
