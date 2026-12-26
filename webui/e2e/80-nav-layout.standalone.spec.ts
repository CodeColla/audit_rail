import { test, expect, APIRequestContext, Page } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

/**
 * #80 — the regrouped sidebar on laptop screens. For the Super Admin, an Editor and a Viewer at
 * 1366x768 and 1280x720: every group renders, the default (Overview + Compliance open) fits with
 * no scrolling, the pinned Integrations / Settings footer is fully on screen, the group of the
 * current page opens by itself, and no stale "New" badge is left.
 *
 * Sidebar screenshots are attached to each test; set NAV_SHOTS_DIR to also write them there.
 */

const PASSWORD = "Passw0rdOne";
const stamp = Date.now();
const auth = (t: string) => ({ Authorization: `Bearer ${t}` });
const SHOTS = process.env.NAV_SHOTS_DIR;

const VIEWPORTS = [{ width: 1366, height: 768 }, { width: 1280, height: 720 }];
const GROUPS = ["Compliance", "Governance & Risk", "Security & Infrastructure", "People & Access"];
const ROLES = ["Super Admin", "Editor", "Viewer"] as const;
// The first Settings tab each role holds: Editors and Viewers have trust_center.view only.
const SETTINGS_TARGET: Record<(typeof ROLES)[number], string> = {
  "Super Admin": "/admin", Editor: "/admin/trust", Viewer: "/admin/trust",
};

const emails: Record<string, string> = {};
let ownerToken = "";

async function makeMember(request: APIRequestContext, roleName: string) {
  const email = `layout-${roleName.toLowerCase()}-${stamp}@example.com`;
  const r = await request.post("/api/e2e/make-member", { headers: auth(ownerToken),
    data: { email, full_name: `Layout ${roleName}`, role_name: roleName, password: PASSWORD } });
  expect(r.status(), await r.text()).toBe(201);
  return email;
}

async function uiLogin(page: Page, email: string) {
  await page.goto("/login");
  await page.evaluate(() => localStorage.clear());
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });
}

const sidebar = (page: Page) => page.locator("aside").first();
const mainNav = (page: Page) => page.getByRole("navigation", { name: "Main" });
const groupButton = (page: Page, name: string) => mainNav(page).getByRole("button", { name: `${name} section`, exact: true });
const navLink = (page: Page, name: string) => sidebar(page).getByRole("link", { name, exact: true });

async function shot(page: Page, name: string) {
  const buf = await sidebar(page).screenshot();
  await test.info().attach(name, { body: buf, contentType: "image/png" });
  if (SHOTS) {
    fs.mkdirSync(SHOTS, { recursive: true });
    fs.writeFileSync(path.join(SHOTS, name), buf);
  }
}

function watchErrors(page: Page) {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  // A refused API call also logs a bare "Failed to load resource"; record the request instead, so
  // a failure names its URL.
  page.on("console", (m) => {
    if (m.type() === "error" && !m.text().startsWith("Failed to load resource")) errors.push(`console: ${m.text()}`);
  });
  page.on("response", (r) => {
    if (r.url().includes("/api/") && r.status() >= 400)
      errors.push(`${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}`);
  });
  return errors;
}

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => {
  emails["Super Admin"] = `layout-owner-${stamp}@example.com`;
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Layout Owner", email: emails["Super Admin"], password: PASSWORD,
    organisation_name: `Layout Org ${stamp}`, gst_number: null } });
  expect(s.status(), await s.text()).toBe(201);
  ownerToken = (await s.json()).access_token;
  emails.Editor = await makeMember(request, "Editor");
  emails.Viewer = await makeMember(request, "Viewer");
});

for (const role of ROLES) {
  for (const vp of VIEWPORTS) {
    const size = `${vp.width}x${vp.height}`;
    test(`${role} at ${size}: groups, fit, footer, auto-expand, no badges`, async ({ page }) => {
      const errors = watchErrors(page);
      await page.setViewportSize(vp);
      await uiLogin(page, emails[role]);
      await page.goto("/");
      await page.waitForLoadState("networkidle", { timeout: 10_000 }).catch(() => {});

      // Every group renders: Overview as a fixed heading, the rest as collapsible headers.
      await expect(mainNav(page).getByText("Overview", { exact: true })).toBeVisible();
      for (const g of GROUPS) await expect(groupButton(page, g)).toBeVisible();
      await expect(navLink(page, "Dashboard")).toHaveAttribute("aria-current", "page");
      await expect(navLink(page, "Reports")).toBeVisible();

      // First visit: Compliance open, the rest folded.
      await expect(groupButton(page, "Compliance")).toHaveAttribute("aria-expanded", "true");
      for (const g of GROUPS.slice(1)) await expect(groupButton(page, g)).toHaveAttribute("aria-expanded", "false");
      for (const l of ["Audits", "Controls", "Control tests", "Evidence", "Findings", "Documents"])
        await expect(navLink(page, l)).toBeVisible();

      // The default state fits: no scrolling inside the list, none on the page for the sidebar.
      const overflow = await mainNav(page).evaluate((n) => n.scrollHeight - n.clientHeight);
      expect(overflow, `nav overflows by ${overflow}px at ${size}`).toBeLessThanOrEqual(1);
      const box = await sidebar(page).boundingBox();
      expect(box!.y + box!.height).toBeLessThanOrEqual(vp.height + 1);

      // The pinned footer is fully on screen without scrolling.
      await expect(navLink(page, "Integrations")).toBeInViewport({ ratio: 1 });
      await expect(navLink(page, "Settings")).toBeInViewport({ ratio: 1 });
      await expect(navLink(page, "Settings")).toHaveAttribute("href", SETTINGS_TARGET[role]);
      for (const old of ["Roles", "API tokens", "Trust page", "Admin", "Answer library"])
        await expect(navLink(page, old)).toHaveCount(0);

      // No stale badge anywhere in the sidebar.
      expect(await sidebar(page).innerText()).not.toMatch(/\bNew\b/);
      await shot(page, `${role.replace(/ /g, "-").toLowerCase()}-${size}-dashboard.png`);

      // A page in a folded group opens that group, and its entry is on screen and current.
      await page.goto("/servers");
      await expect(groupButton(page, "Security & Infrastructure")).toHaveAttribute("aria-expanded", "true");
      await expect(navLink(page, "Servers")).toHaveAttribute("aria-current", "page");
      await expect(navLink(page, "Servers")).toBeInViewport({ ratio: 1 });
      await expect(navLink(page, "Integrations")).toBeInViewport({ ratio: 1 });
      await shot(page, `${role.replace(/ /g, "-").toLowerCase()}-${size}-servers.png`);

      await page.goto("/access-reviews");
      await expect(groupButton(page, "People & Access")).toHaveAttribute("aria-expanded", "true");
      await expect(navLink(page, "Access reviews")).toBeInViewport({ ratio: 1 });
      await expect(navLink(page, "Settings")).toBeInViewport({ ratio: 1 });

      expect(errors, `console/page errors for ${role} at ${size}`).toEqual([]);
    });
  }
}

test("open groups are remembered; the current group reopens on navigation", async ({ page }) => {
  await uiLogin(page, emails["Super Admin"]);
  await page.goto("/");
  await groupButton(page, "Compliance").click();
  await expect(groupButton(page, "Compliance")).toHaveAttribute("aria-expanded", "false");
  await expect(navLink(page, "Documents")).toBeHidden();
  await groupButton(page, "Governance & Risk").click();
  await expect(navLink(page, "Tasks & Calendar")).toBeVisible();
  expect(await page.evaluate(() => JSON.parse(localStorage.getItem("ar.nav.open") ?? "null"))).toEqual(["governance"]);

  await page.reload();
  await expect(groupButton(page, "Compliance")).toHaveAttribute("aria-expanded", "false");
  await expect(groupButton(page, "Governance & Risk")).toHaveAttribute("aria-expanded", "true");

  // The current group can be folded by hand, and opens again on the next navigation into it.
  await page.goto("/controls");
  await expect(groupButton(page, "Compliance")).toHaveAttribute("aria-expanded", "true");
  await groupButton(page, "Compliance").click();
  await expect(groupButton(page, "Compliance")).toHaveAttribute("aria-expanded", "false");
  await page.goto("/evidence");
  await expect(groupButton(page, "Compliance")).toHaveAttribute("aria-expanded", "true");
  await expect(navLink(page, "Evidence")).toHaveAttribute("aria-current", "page");

  // Leaving it again: Compliance was never stored as open, so it folds back.
  await page.goto("/");
  await expect(groupButton(page, "Compliance")).toHaveAttribute("aria-expanded", "false");
});

test("Settings and Integrations light up separately; Settings tabs switch pages", async ({ page }) => {
  await uiLogin(page, emails["Super Admin"]);
  await page.goto("/admin/integrations");
  await expect(navLink(page, "Integrations")).toHaveAttribute("aria-current", "page");
  await expect(navLink(page, "Settings")).not.toHaveAttribute("aria-current", "page");

  await navLink(page, "Settings").click();
  await expect(page).toHaveURL(/\/admin$/);
  await expect(navLink(page, "Settings")).toHaveAttribute("aria-current", "page");
  await expect(navLink(page, "Integrations")).not.toHaveAttribute("aria-current", "page");
  const tabs = page.getByRole("tablist", { name: "Settings" });
  await expect(tabs.getByRole("tab")).toHaveText(["General", "Roles", "API tokens", "Trust page"]);
  await expect(tabs.getByRole("tab", { name: "General" })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("heading", { name: "Masters" })).toBeVisible();

  for (const [tab, url, heading] of [["Roles", /\/roles$/, "Roles"], ["API tokens", /\/admin\/api-tokens$/, "API tokens"],
                                     ["Trust page", /\/admin\/trust$/, "Trust page"]] as const) {
    await tabs.getByRole("tab", { name: tab }).click();
    await expect(page).toHaveURL(url);
    await expect(page.getByRole("heading", { name: heading, exact: true })).toBeVisible();
    await expect(tabs.getByRole("tab", { name: tab })).toHaveAttribute("aria-selected", "true");
    await expect(navLink(page, "Settings")).toHaveAttribute("aria-current", "page");
  }

  await page.goto("/settings");
  await expect(page).toHaveURL(/\/admin$/);
});

test("Answer library is a tab of Audits, and Audits stays lit on it", async ({ page }) => {
  await uiLogin(page, emails.Editor);
  await navLink(page, "Audits").click();
  await expect(page).toHaveURL(/\/audits$/);
  const tabs = page.getByRole("tablist", { name: "Audits" });
  await expect(tabs.getByRole("tab")).toHaveText(["Audits", "Answer library"]);
  await tabs.getByRole("tab", { name: "Answer library" }).click();
  await expect(page).toHaveURL(/\/answer-library$/);
  await expect(page.getByRole("heading", { name: "Answer library" })).toBeVisible();
  await expect(navLink(page, "Audits")).toHaveAttribute("aria-current", "page");
});
