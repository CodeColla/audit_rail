import { test, expect, APIRequestContext, Page } from "@playwright/test";

/**
 * 1.6.0 #91 — the Cyber calendar (Tasks → "Cyber calendar"), end to end in a real browser:
 * the four views, the layer toggles (URL + remembered per browser), creating an "Other" event,
 * marking a compliance occurrence done from its drawer, and the old `?tab=annual&year=` link
 * landing on the year view.
 *
 * Self-contained: signs up its own organisation. Every address is a placeholder on example.com;
 * no title carries personal data.
 */

const PASSWORD = "Passw0rdOne";
const stamp = Date.now();
const auth = (t: string) => ({ Authorization: `Bearer ${t}` });

// Local calendar days: toISOString() is UTC and would put "today" on yesterday east of UTC.
const pad = (n: number) => String(n).padStart(2, "0");
const localDay = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const TODAY = localDay(new Date());

let ownerEmail = "", ownerToken = "";

async function uiLogin(page: Page) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(ownerEmail);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });
}

async function addActivity(request: APIRequestContext, title: string) {
  const r = await request.post("/api/compliance-calendar/activities", { headers: auth(ownerToken),
    data: { title, activity_type: "DR drill", start_date: TODAY } });
  expect(r.status(), await r.text()).toBe(201);
}

/** A calendar item, found by its accessible name ("<title>, <kind>, <layer>, <status>, <when>"). */
const item = (page: Page, title: string) =>
  page.getByRole("button", { name: new RegExp(`^${title.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")},`) });

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => {
  ownerEmail = `cyber-cal-${stamp}@example.com`;
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Calendar Owner", email: ownerEmail, password: PASSWORD,
    organisation_name: `Cyber Calendar Org ${stamp}`, gst_number: null } });
  expect(s.status(), await s.text()).toBe(201);
  ownerToken = (await s.json()).access_token;
});

test("the tab is called Cyber calendar and walks month → week → year → agenda", async ({ page }) => {
  await uiLogin(page);
  await page.goto("/tasks");
  await page.getByRole("button", { name: "Cyber calendar", exact: true }).click();
  await expect(page).toHaveURL(/tab=calendar/);

  const views = page.getByRole("group", { name: "Calendar view" });
  await expect(views.getByRole("button", { name: "month" })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("table", { name: "Month" })).toBeVisible();

  await views.getByRole("button", { name: "week" }).click();
  await expect(page).toHaveURL(/view=week/);
  await expect(page.getByRole("table", { name: "Week" })).toBeVisible();

  await views.getByRole("button", { name: "year" }).click();
  await expect(page).toHaveURL(/view=year/);
  await expect(page.getByRole("heading", { level: 2, name: TODAY.slice(0, 4) })).toBeVisible();
  await page.getByRole("button", { name: "Next year" }).click();
  await expect(page.getByRole("heading", { level: 2, name: String(Number(TODAY.slice(0, 4)) + 1) })).toBeVisible();
  await page.getByRole("button", { name: "Today" }).click();
  await expect(page.getByRole("heading", { level: 2, name: TODAY.slice(0, 4) })).toBeVisible();

  await views.getByRole("button", { name: "agenda" }).click();
  await expect(page).toHaveURL(/view=agenda/);
});

test("an Other event is created from the toolbar and shows in the agenda", async ({ page }) => {
  const title = `Change freeze ${stamp}`;
  await uiLogin(page);
  await page.goto("/tasks?tab=calendar&view=agenda");
  await page.getByRole("button", { name: "New event" }).click();
  const dialog = page.getByRole("dialog", { name: "New event" });
  await dialog.getByLabel("Title *").fill(title);
  await dialog.getByLabel("Starts *").fill(TODAY);
  await dialog.getByRole("button", { name: "Add event" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(item(page, title)).toBeVisible();

  await item(page, title).click();
  const drawer = page.getByRole("dialog", { name: title });
  await expect(drawer).toBeVisible();
  await expect(page).toHaveURL(/event=/);
  await expect(drawer.getByText("Everyone in the organisation who can see the calendar")).toBeVisible();
});

test("layer toggles filter the view, live in the URL and are remembered", async ({ page }) => {
  const title = `Change freeze ${stamp}`;
  await uiLogin(page);
  await page.goto("/tasks?tab=calendar&view=agenda");
  const layers = page.getByRole("group", { name: "Layers" });
  const other = layers.getByRole("button", { name: /^Other:/ });
  await expect(other).toHaveAttribute("aria-pressed", "true");
  await expect(item(page, title)).toBeVisible();

  await other.click();
  await expect(other).toHaveAttribute("aria-pressed", "false");
  await expect(page).toHaveURL(/layers=tasks%2Ccompliance|layers=tasks,compliance/);
  await expect(item(page, title)).toHaveCount(0);
  await expect(other).toHaveAccessibleName(/^Other: 1 item/);   // counts still shown when off

  // No `layers` in the URL: the browser's last choice applies.
  await page.goto("/tasks?tab=calendar&view=agenda");
  await expect(layers.getByRole("button", { name: /^Other:/ })).toHaveAttribute("aria-pressed", "false");
  await layers.getByRole("button", { name: /^Other:/ }).click();
  await expect(item(page, title)).toBeVisible();
});

test("a compliance occurrence opens in its drawer and can be marked done", async ({ page, request }) => {
  const title = `Quarterly DR drill ${stamp}`;
  await addActivity(request, title);
  await uiLogin(page);
  await page.goto("/tasks?tab=calendar&view=agenda&layers=compliance");
  await expect(item(page, title)).toBeVisible();
  await item(page, title).click();
  await expect(page).toHaveURL(/occurrence=/);

  const drawer = page.getByRole("dialog", { name: title });
  await drawer.getByRole("button", { name: "Done", exact: true }).click();
  await drawer.getByRole("button", { name: "Close" }).click();
  await expect(page).not.toHaveURL(/occurrence=/);
  await expect(item(page, title)).toHaveAccessibleName(/, Done,/);
});

test("compliance activities are managed from their own panel", async ({ page }) => {
  await uiLogin(page);
  await page.goto("/tasks?tab=calendar");
  await page.getByRole("button", { name: "Compliance activities" }).click();
  const panel = page.getByRole("dialog", { name: "Compliance activities" });
  await expect(panel.getByText(`Quarterly DR drill ${stamp}`)).toBeVisible();
  await expect(panel.getByRole("button", { name: /Add activity/ })).toBeVisible();
});

test("old links keep working: ?tab=annual&year= opens the year view", async ({ page }) => {
  await uiLogin(page);
  await page.goto("/tasks?tab=annual&year=2027");
  await expect(page).toHaveURL(/tab=calendar&view=year&date=2027-01-01/);
  await expect(page.getByRole("heading", { level: 2, name: "2027" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Cyber calendar", exact: true })).toHaveAttribute("aria-current", "page");

  await page.goto("/tasks?tab=calendar");
  await expect(page.getByRole("table", { name: "Month" })).toBeVisible();
});
