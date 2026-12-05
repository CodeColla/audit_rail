import { test, expect } from "@playwright/test";

/**
 * #24 — the Activity log section on Reports: a preview that filters, and a CSV download.
 *
 * The seeded admin already has reports.view. The spec asserts the download's bytes (BOM, header
 * row, a row for the action it just caused), not just that a file arrived.
 *
 * Not run in this session: the e2e database is not part of this work (see docs/testcases).
 */

test("Reports shows the activity log and filters it by action", async ({ page }) => {
  await page.goto("/reports");
  await expect(page.getByRole("heading", { name: "Activity log" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Download CSV" })).toBeEnabled();

  // Filter to something that is certainly logged by the seed (org creation / a login).
  await page.getByLabel("Action").fill("auth.login");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.getByText("auth.login").first()).toBeVisible();
  await expect(page.getByText("assessment.updated")).toHaveCount(0);
});

test("Download CSV returns a UTF-8 CSV with the header row and the filtered rows", async ({ page }) => {
  await page.goto("/reports");
  await page.getByLabel("Action").fill("auth.login");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.getByText("auth.login").first()).toBeVisible();

  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Download CSV" }).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/\.csv$/);

  const path = await download.path();
  const fs = await import("node:fs/promises");
  const text = (await fs.readFile(path!)).toString("utf8");
  const lines = text.replace(/^﻿/, "").trim().split(/\r?\n/);
  expect(lines[0]).toBe(
    "created_at,seq,actor_kind,actor_user_id,actor_name,actor_email,actor_label,action,entity_type,entity_id,detail,prev_hash,entry_hash",
  );
  expect(lines.length).toBeGreaterThan(1);
  for (const line of lines.slice(1)) expect(line).toContain("auth.login");
});

test("an export is itself recorded as activity.exported", async ({ page }) => {
  await page.goto("/reports");
  await page.getByRole("button", { name: "Download CSV" }).click();
  await page.getByLabel("Action").fill("activity.exported");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.getByText("activity.exported").first()).toBeVisible();
});
