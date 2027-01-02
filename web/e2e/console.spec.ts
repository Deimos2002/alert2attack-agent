import { expect, test } from "@playwright/test";

const CASE = "/cases/otrf_cmd_mshta_vbscript_execute_psh";

test("open a recorded case, check a citation, approve an action and dispute a claim", async ({ page }) => {
  await page.goto("/");
  await page.locator(`a[href="${CASE}"]`).click();
  await expect(page.getByText("Verdict: Malicious")).toBeVisible();

  await page.getByRole("button", { name: "attack-T1218.005" }).first().click();
  await expect(page.getByRole("complementary", { name: "Evidence attack-T1218.005" })).toContainText("Mshta");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("complementary", { name: "Evidence ev-0008" })).toBeVisible();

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

test("the graph and the timeline open the recorded events behind them", async ({ page }) => {
  await page.goto(CASE);
  const graph = page.getByRole("region", { name: "Process graph" });
  const strip = page.getByRole("region", { name: "Event timeline" });
  const panel = page.getByRole("complementary");

  await expect(strip.getByRole("button")).toHaveCount(48);
  await expect(graph).toContainText("No process started by mshta.exe is recorded in this window.");

  await graph.getByRole("button", { name: /accessed by cmd\.exe/ }).click();
  await expect(panel).toContainText("cmd.exe accessed mshta.exe");

  await strip.locator('[aria-pressed="true"]').focus();
  await page.keyboard.press("ArrowRight");
  await expect(panel).toContainText("cmd.exe started mshta.exe");
  await expect(page).toHaveURL(/ev=ev-0008/);
});

test("a fresh run streams its steps and ends in a case file", async ({ page }) => {
  // The published image asks for a live model; this test needs no key and spends nothing.
  await page.route("**/investigations", (route) =>
    route.request().method() === "POST"
      ? route.continue({ postData: JSON.stringify({ ...route.request().postDataJSON(), model: "replay" }) })
      : route.continue(),
  );
  await page.goto("/cases/otrf_empire_launcher_vbs");
  await page.getByRole("button", { name: "Run again", exact: true }).click(); // every alert ships with a saved answer
  await expect(page.getByRole("heading", { name: /Live run/ })).toBeVisible();
  await expect(page.getByText(/^Verdict: /)).toBeVisible();
  await expect(page.getByText(/^Answered by replay/)).toBeVisible({ timeout: 20_000 });
});

test("the queue search narrows the list", async ({ page }) => {
  await page.goto("/");
  const rows = page.locator("tbody tr");
  await expect(rows).toHaveCount(34);
  await page.getByLabel("Search alerts").fill("psexec");
  await expect(rows).toHaveCount(1);
});
