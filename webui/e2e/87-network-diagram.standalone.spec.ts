import { test, expect, APIRequestContext, Page, Request } from "@playwright/test";

/**
 * #87 — a versioned network diagram, end to end in a real browser: draw two shapes and an arrow
 * on the Excalidraw canvas, label the version "Production LAN 2026", request sign-off (which
 * exports the snapshot), approve, publish, read it back (snapshot and read-only canvas, PNG/SVG
 * download), start a new version, edit it, and compare the two.
 *
 * The acceptance check (PLAN §2.6): **not one request leaves the app's own origin** while
 * the canvas is loaded, drawn on and exported. An air-gapped install has nowhere else to go,
 * so every request the page makes is recorded and checked against the UI origin. data: and blob:
 * URLs are local to the page.
 *
 * Self-contained: signs up its own organisation and needs no seed and no test hooks.
 */

const PASSWORD = "Passw0rdOne";
const stamp = Date.now();
const LABEL = "Production LAN 2026";
const TITLE = `Production LAN ${stamp}`;
const auth = (t: string) => ({ Authorization: `Bearer ${t}` });
let email = "";
let token = "";
let docId = "";

test.describe.configure({ mode: "serial" });
test.setTimeout(120_000);

test.beforeAll(async ({ request }) => {
  email = `net-${stamp}@example.com`;
  const s = await request.post("/api/auth/signup", { data: {
    full_name: "Net Owner", email, password: PASSWORD, organisation_name: `Diagram Org ${stamp}`, gst_number: null } });
  expect(s.status(), await s.text()).toBe(201);
  token = (await s.json()).access_token;
});

/** Every request the page makes that is not to the UI's own origin (or a data:/blob: URL). */
function watchOrigins(page: Page, origin: string) {
  const outside: string[] = [];
  const failedApi: string[] = [];
  const fonts: string[] = [];
  page.on("request", (r: Request) => {
    const u = r.url();
    if (u.startsWith("data:") || u.startsWith("blob:")) return;
    if (new URL(u).origin !== origin) outside.push(`${r.method()} ${u}`);
    else if (new URL(u).pathname.startsWith("/excalidraw-assets/fonts/")) fonts.push(u);
  });
  page.on("response", (r) => {
    if (r.url().includes("/api/") && r.status() >= 400) failedApi.push(`${r.status()} ${r.url()}`);
  });
  return { outside, failedApi, fonts };
}

async function uiLogin(page: Page) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 15_000 });
}

async function detail(request: APIRequestContext) {
  const r = await request.get(`/api/documents/${docId}`, { headers: auth(token) });
  expect(r.status()).toBe(200);
  return r.json();
}

const elementsOf = (v: any) => (JSON.parse(v?.content || "{}").elements ?? []) as any[];

/** Drag on the canvas from (x1,y1) to (x2,y2), as fractions of its box. */
async function drag(page: Page, x1: number, y1: number, x2: number, y2: number) {
  const box = (await page.getByTestId("diagram-canvas").boundingBox())!;
  const at = (fx: number, fy: number) => [box.x + box.width * fx, box.y + box.height * fy] as const;
  await page.mouse.move(...at(x1, y1));
  await page.mouse.down();
  await page.mouse.move(...at((x1 + x2) / 2, (y1 + y2) / 2), { steps: 5 });
  await page.mouse.move(...at(x2, y2), { steps: 5 });
  await page.mouse.up();
}

async function tool(page: Page, name: "rectangle" | "ellipse" | "arrow" | "selection") {
  // Excalidraw's tool buttons are radio inputs drawn over by their icon: click the label.
  await page.locator(`label:has([data-testid="toolbar-${name}"])`).click();
}

async function networkShape(page: Page, label: string) {
  await page.getByRole("button", { name: "Network shapes ▾" }).click();
  await page.getByRole("menuitem", { name: label }).click();
}

test("draw, label, sign off, publish, read back, new version, compare — all on our own origin", async ({ page, request, baseURL }) => {
  const watch = watchOrigins(page, new URL(baseURL!).origin);
  await uiLogin(page);

  // ── create a diagram from the Documents list
  await page.goto("/documents");
  await page.getByRole("button", { name: "New document" }).first().click();
  const modal = page.getByRole("dialog");
  await modal.getByPlaceholder("Information Security Policy").fill(TITLE);
  await modal.getByRole("button", { name: "Diagram", exact: true }).click();
  await modal.locator("label", { hasText: "Owner" }).locator("select").selectOption({ index: 1 });
  await modal.getByRole("button", { name: "Create & write" }).click();
  await expect(page).toHaveURL(/\/documents\/[0-9a-f-]{36}$/);
  docId = page.url().split("/").pop()!;
  await expect(page.locator(".excalidraw")).toBeVisible({ timeout: 30_000 });

  // formal by default: the "architect" stroke and the normal font
  const start = (await detail(request)).open_version;
  expect(JSON.parse(start.content).appState).toMatchObject({ currentItemRoughness: 0, currentItemFontFamily: 6 });

  // ── two shapes and an arrow between them, then one shape from our own network set
  // (the right half: picking a tool opens Excalidraw's style panel over the left edge)
  await tool(page, "rectangle");
  await drag(page, 0.4, 0.55, 0.52, 0.7);
  await tool(page, "ellipse");
  await drag(page, 0.75, 0.55, 0.88, 0.7);
  await tool(page, "arrow");
  await drag(page, 0.53, 0.62, 0.74, 0.62);
  await tool(page, "selection");
  await networkShape(page, "Firewall");

  await page.getByLabel("Version label").fill(LABEL);
  await page.getByLabel("Version label").press("Enter");

  await expect.poll(async () => {
    const v = (await detail(request)).open_version;
    return { types: elementsOf(v).map((e) => e.type).sort(), label: v.label };
  }, { timeout: 15_000 }).toEqual({
    types: ["arrow", "ellipse", "rectangle", "rectangle", "text"], label: LABEL });

  // ── request sign-off: the snapshot is exported in the browser and uploaded first
  await page.getByRole("button", { name: "Request sign-off" }).click();
  const req = page.getByRole("dialog", { name: "Request approval" });
  await req.getByRole("checkbox").first().check();
  await req.getByRole("button", { name: /^Request 1 of 1 approval/ }).click();
  await expect(req).toBeHidden({ timeout: 30_000 });
  const pending = (await detail(request)).open_version;
  expect(pending.status).toBe("PENDING_APPROVAL");
  expect(pending.snapshot).toMatchObject({ current: true, has_svg: true });

  // ── approve and publish from the compliance rail
  await page.getByRole("button", { name: "Compliance", exact: true }).click();
  await page.getByRole("button", { name: "Approvals", exact: true }).click();
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  await page.getByRole("button", { name: "Publish v1.0" }).click();
  await expect.poll(async () => (await detail(request)).current_published_version_id, { timeout: 15_000 })
    .toBeTruthy();
  const v1 = (await detail(request)).current_published_version_id as string;

  // ── read it back: the approved picture, then the canvas view-only
  await page.reload();
  await expect(page.getByText(/v1\.0 is approved and locked/)).toBeVisible();
  const img = page.getByTestId("diagram-snapshot");
  await expect(img).toBeVisible();
  expect(await img.evaluate((i: HTMLImageElement) => i.naturalWidth)).toBeGreaterThan(100);
  await expect(page.getByText(LABEL).first()).toBeVisible();
  await page.getByRole("button", { name: "Open read-only canvas" }).click();
  await expect(page.locator(".excalidraw")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByTestId("toolbar-rectangle")).toHaveCount(0);   // view mode: no tools
  await page.getByRole("button", { name: "Show snapshot" }).click();

  // the downloads: PNG inline-able, SVG only ever as an attachment
  await page.getByRole("button", { name: "Export ▾" }).click();
  const [svg] = await Promise.all([page.waitForEvent("download"),
    page.getByRole("button", { name: "SVG", exact: true }).click()]);
  expect(svg.suggestedFilename()).toMatch(/v1\.0\.svg$/);
  const svgText = await (await import("node:fs/promises")).readFile((await svg.path())!, "utf8");
  expect(svgText).toContain("<svg");

  // ── a new version copies the canvas and label, not the snapshot
  await page.getByRole("button", { name: "Start v1.1 draft" }).click();
  await expect(page.locator(".excalidraw")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByLabel("Version label")).toHaveValue(LABEL);
  let draft = (await detail(request)).open_version;
  expect(draft.snapshot).toBeNull();
  expect(elementsOf(draft)).toHaveLength(5);

  await networkShape(page, "Switch");
  await page.getByLabel("Version label").fill("Post-DR Cutover");
  await page.getByLabel("Version label").press("Enter");
  await expect.poll(async () => elementsOf((await detail(request)).open_version).length,
    { timeout: 15_000 }).toBe(7);
  draft = (await detail(request)).open_version;
  expect(draft.label).toBe("Post-DR Cutover");

  // ── compare: an element summary, and the approved picture beside the draft
  await page.getByRole("button", { name: "Compliance", exact: true }).click();   // closed by the reload
  await page.getByRole("button", { name: /^Versions \d+$/ }).click();
  await page.getByRole("button", { name: "Compare versions" }).click();
  const cmp = page.getByRole("dialog", { name: "Compare versions" });
  await expect(cmp.getByText("+1 added")).toBeVisible();
  await expect(cmp.getByText('+ added rectangle "Switch"')).toBeVisible();
  await expect(cmp.getByTestId("diagram-compare").getByTestId("diagram-snapshot")).toHaveCount(1);
  const diff = await (await request.get(`/api/documents/${docId}/diff?from_version=${v1}&to_version=${draft.id}`,
    { headers: auth(token) })).json();
  expect(diff).toMatchObject({ diagram: true, added: 1, removed: 0 });

  // ── the acceptance check
  expect(watch.outside, `requests left the app's origin:\n${watch.outside.join("\n")}`).toEqual([]);
  expect(watch.failedApi, watch.failedApi.join("\n")).toEqual([]);
  // ...and the canvas did load its fonts, from our own copy, so the check above is not vacuous
  expect(watch.fonts.length).toBeGreaterThan(0);
});
