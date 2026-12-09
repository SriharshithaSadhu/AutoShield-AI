import { test, expect } from "@playwright/test";
test("network intelligence keeps provenance and unavailable detectors explicit", async ({
  page,
}) => {
  const token = process.env.AUTOSHIELD_E2E_TOKEN;
  if (!token) throw new Error("Set local operator token");
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("/");
  await page.getByLabel("Local operator access token").fill(token);
  await page.getByRole("button", { name: "Open console", exact: true }).click();
  await page
    .getByRole("button", { name: "Network intelligence", exact: true })
    .click();
  await expect(
    page.getByRole("heading", {
      name: "Network intelligence",
      exact: true,
      level: 2,
    }),
  ).toBeVisible();
  await expect(
    page.getByText("No qualified live ML model", { exact: false }),
  ).toBeVisible();
  await page
    .getByLabel("Telemetry provenance")
    .selectOption("reference_fixture");
  await page
    .getByRole("button", { name: "Feature compatibility", exact: true })
    .click();
  await expect(
    page.getByText('"historical_ml_inference_permitted": false', {
      exact: false,
    }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "System health", exact: true })
    .click();
  await expect(
    page.getByText('"live_capture_executed": false', { exact: false }),
  ).toBeVisible();
  expect(errors).toEqual([]);
  await page.screenshot({
    path: "test-results/network-intelligence.png",
    fullPage: true,
  });
});
