import { test, expect } from "@playwright/test";
test("network intelligence keeps provenance and unavailable detectors explicit", async ({
  page,
}) => {
  const token = process.env.AUTOSHIELD_E2E_TOKEN;
  if (!token) throw new Error("Set local operator token");
  const enrolled = await page.request.post("/api/network-sensors", {
    headers: { Authorization: "Bearer " + token },
    data: {
      name: "Browser reference-only network source",
      interface: "fixture0",
      provider: "native_pcap_v1",
      mode: "reference_fixture",
      authorized_source: true,
    },
  });
  expect(enrolled.status()).toBe(201);
  const socketName = "Browser socket source " + Date.now();
  const socketSource = await page.request.post("/api/sensors", {
    headers: { Authorization: "Bearer " + token },
    data: {
      name: socketName,
      interface: "loopback",
      authorized_interface: true,
    },
  });
  expect(socketSource.status()).toBe(201);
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
    .getByText("First-run packet sensor setup", { exact: true })
    .click();
  await expect(
    page.getByRole("button", {
      name: "Enroll selected packet sensor",
      exact: true,
    }),
  ).toBeDisabled();
  await expect(page.getByLabel("Authorized capture interface")).toHaveValue("");
  await page
    .getByRole("button", { name: "Native profile", exact: true })
    .click();
  await expect(
    page.getByText('"profile": "autoshield_native16_v1"', { exact: false }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Coverage", exact: true }).click();
  await expect(
    page.getByRole("heading", {
      name: "Observation coverage, not measured security coverage",
    }),
  ).toBeVisible();
  await page.screenshot({
    path: "test-results/network-live-coverage.png",
    fullPage: true,
  });
  await page
    .getByLabel("Telemetry provenance")
    .selectOption("reference_fixture");
  await page
    .getByRole("button", { name: "Window profile", exact: true })
    .click();
  await expect(
    page.getByText('"profile": "autoshield_window12_v1"', { exact: false }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Coverage", exact: true }).click();
  await expect(
    page.getByRole("heading", {
      name: "Observation coverage, not measured security coverage",
    }),
  ).toBeVisible();
  await expect(
    page.getByText("Actual ML inference attempts: 0", { exact: false }),
  ).toBeVisible();
  await page.screenshot({
    path: "test-results/network-coverage.png",
    fullPage: true,
  });
  await page
    .getByRole("button", { name: "Feature compatibility", exact: true })
    .click();
  await expect(
    page.getByText('"historical_ml_inference_permitted": false', {
      exact: false,
    }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Native data", exact: true }).click();
  await expect(
    page.getByText('"training_permitted": false', { exact: false }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "System health", exact: true })
    .click();
  await expect(
    page.getByText('"probe_performed_capture": false', { exact: false }),
  ).toBeVisible();
  expect(errors).toEqual([]);
  await page.screenshot({
    path: "test-results/network-intelligence.png",
    fullPage: true,
  });
  await page.getByRole("button", { name: "Live sensors", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: new RegExp(socketName), level: 3 }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", {
      name: /Browser reference-only network source/,
      level: 3,
    }),
  ).toHaveCount(0);
});
