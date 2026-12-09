import { expect, test } from "@playwright/test";

test("open a recorded case, check a citation, approve an action and dispute a claim", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("link", { name: "Start here: a recorded investigation" }).click();
  await expect(page.getByText("Verdict", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: /^ev-\d+/ }).first().click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toBeHidden();

  await page.getByRole("button", { name: "Approve", exact: true }).first().click();
  await expect(page.getByText(/^Approved by/).first()).toBeVisible();

  await page.getByRole("button", { name: "Dispute", exact: true }).first().click();
  await page.getByRole("textbox", { name: "Dispute" }).fill("Seen in the maintenance window");
  await page.getByRole("button", { name: "Dispute", exact: true }).first().click();

  // Both decisions come back from the API, not from page state.
  await page.reload();
  await expect(page.getByText(/^Approved by/).first()).toBeVisible();
  await expect(page.getByText(/Seen in the maintenance window/)).toBeVisible();
});

test("the queue search narrows the list", async ({ page }) => {
  await page.goto("/");
  const rows = page.locator("tbody tr");
  await expect(rows).toHaveCount(33);
  await page.getByLabel("Search").fill("psexec");
  await expect(rows).toHaveCount(1);
});
