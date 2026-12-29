import { test, expect, Download, Page } from "@playwright/test";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * #86: ISMS scope & SoA profile, end to end: sign up → the onboarding step → the manufacturing
 * preset → finish → the proposal marks the SDLC clauses out of scope with the justification →
 * accept all → the SoA page shows them not applicable → Controls defaults to In scope and the
 * toggle reveals the dormant ones → the exported SoA carries the ISMS scope section.
 *
 * Self-contained: signs up its own organisation. A second sign-up checks "Skip for now" and the
 * Dashboard reminder.
 */

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const PASSWORD = "Passw0rdOne";
const stamp = Date.now();
const NO_DEV = "Out of scope: the organisation does not develop software, in house or outsourced.";

async function signUp(page: Page, tag: string) {
  await page.goto("/signup");
  await page.getByLabel("Your name").fill("Scope Owner");
  await page.getByLabel("Work email").fill(`scope-${tag}-${stamp}@example.com`);
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByLabel("Organisation name").fill(`Scope Co ${tag} ${stamp}`);
  await page.getByRole("button", { name: "Create organisation" }).click();
  await expect(page.getByRole("link", { name: "Documents", exact: true })).toBeVisible();
}

async function pdfText(dl: Download): Promise<string> {
  const py = "import sys,pypdf;print(' '.join((p.extract_text() or '') for p in pypdf.PdfReader(sys.argv[1]).pages))";
  return execFileSync(path.join(REPO, ".venv/bin/python"), ["-I", "-c", py, (await dl.path())!], { encoding: "utf8" })
    .replace(/\s+/g, " ");
}

test("onboarding → preset → proposal → apply → SoA, Controls and the export follow", async ({ browser }) => {
  test.setTimeout(180_000);
  const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const page = await ctx.newPage();
  await signUp(page, "flow");

  await expect(page).toHaveURL(/\/onboarding\/scope$/);
  await expect(page.getByRole("heading", { name: "Set up your ISMS scope" })).toBeVisible();
  await page.getByRole("button", { name: "Manufacturing — 1 IT office + plant floors" }).click();
  await expect(page.getByRole("radio", { name: "Manufacturing" })).toHaveAttribute("aria-checked", "true");
  await page.getByRole("button", { name: /Premises/ }).click();
  await expect(page.getByTestId("premise-row")).toHaveCount(4);
  await page.getByRole("button", { name: "Review" }).click();
  await page.getByRole("button", { name: "Finish → see the proposed SoA" }).click();

  await expect(page).toHaveURL(/\/scope\/proposals\//);
  await expect(page.getByRole("heading", { name: "Review proposed applicability" })).toBeVisible();
  const a825 = page.getByTestId("proposal-item").filter({ has: page.getByText("A.8.25", { exact: true }) });
  await expect(a825).toContainText("Out of scope");
  await expect(a825).toContainText(NO_DEV);
  await page.getByRole("button", { name: /^Accept all changes/ }).click();
  await expect(a825).toHaveAttribute("data-decision", "ACCEPTED");
  await page.getByRole("button", { name: /^Apply \d+ accepted$/ }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Apply", exact: true }).click();
  await expect(page.getByText(/^Applied: \d+ SoA clauses and \d+ controls updated\./)).toBeVisible();

  // the SoA: the SDLC clauses are now not applicable, with the rule's justification
  await page.goto("/frameworks");
  await page.getByRole("link", { name: /ISO\/IEC 27001/ }).first().click();
  await page.getByRole("link", { name: "SoA", exact: true }).click();
  await expect(page.getByTestId("soa-scope-banner")).toContainText("confirmed on");
  await expect(page.getByRole("switch", { name: "A.8.25 applicable" })).toHaveAttribute("aria-checked", "false");
  await expect(page.getByLabel("A.8.25 justification")).toHaveValue(NO_DEV);
  const [dl] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Export SoA" }).click()]);
  const text = await pdfText(dl);
  for (const s of ["ISMS scope", "Excluded premises", "Plant 1"]) expect(text).toContain(s);

  // Controls: In scope by default, the dormant ones one click away
  await page.getByRole("link", { name: "Controls", exact: true }).click();
  await expect(page.getByRole("button", { name: "In scope" })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByText("AS 1.a", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Out of scope" }).click();
  await expect(page.getByText("AS 1.a", { exact: true })).toBeVisible();
  await expect(page.getByText(NO_DEV).first()).toBeVisible();

  // the sidebar entry and the history
  await page.getByRole("link", { name: "Scope & SoA profile" }).first().click();
  await page.getByRole("tab", { name: "History" }).click();
  await expect(page.getByText("Started from preset: Manufacturing — 1 IT office + plant floors")).toBeVisible();
  await ctx.close();
});

test("skip for now lands on the Dashboard and the reminder stays away", async ({ browser }) => {
  const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const page = await ctx.newPage();
  await signUp(page, "skip");
  await page.getByRole("button", { name: "Skip for now" }).click();
  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await expect(page.getByTestId("scope-reminder")).toHaveCount(0);
  await ctx.close();
});
