import { test, expect } from "@playwright/test";
test("real MOPSO job exposes bounded candidates and Pareto projection", async ({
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
    .getByRole("button", { name: "AutoML laboratory", exact: true })
    .click();
  await page.getByLabel("Search algorithm").selectOption("mopso");
  await page.getByLabel("Unique candidate budget").fill("4");
  await page
    .getByRole("button", { name: "Run bounded optimizer job", exact: true })
    .click();
  await expect(
    page.getByRole("heading", {
      name: "Candidate evidence · completed",
      exact: true,
    }),
  ).toBeVisible({
    timeout: Number(process.env.AUTOSHIELD_E2E_JOB_TIMEOUT_MS ?? "20000"),
  });
  await expect(
    page.getByRole("img", {
      name: "Candidate quality and model size projection",
    }),
  ).toBeVisible();
  await expect(
    page.getByText("Algorithm: mopso", { exact: false }),
  ).toBeVisible();
  expect(errors).toEqual([]);
  await page.screenshot({
    path: "test-results/mopso-search.png",
    fullPage: true,
  });
});

test("live telemetry page preserves incompatibility and explicit enrollment authorization", async ({
  page,
}) => {
  const token = process.env.AUTOSHIELD_E2E_TOKEN;
  if (!token) throw new Error("Set local operator token");
  await page.goto("/");
  await page.getByLabel("Local operator access token").fill(token);
  await page.getByRole("button", { name: "Open console", exact: true }).click();
  await page.getByRole("button", { name: "Live sensors", exact: true }).click();
  await expect(
    page.getByRole("heading", {
      name: "Live telemetry · sensor management",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Enroll loopback sensor", exact: true }),
  ).toBeDisabled();
  await expect(
    page.getByText("TELEMETRY ONLY · NO COMPATIBLE QUALIFIED LIVE MODEL", {
      exact: true,
    }),
  ).toBeVisible();
  await page
    .getByRole("heading", { name: "Registered sensors", exact: true })
    .locator("..")
    .screenshot({ path: "test-results/live-sensor-status.png" });
});
test("CSE historical profile replays without labels and shows scoped qualification", async ({
  page,
}) => {
  const token = process.env.AUTOSHIELD_E2E_TOKEN;
  if (!token) throw new Error("Set the local operator token");
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto("/");
  await page.getByLabel("Local operator access token").fill(token);
  await page.getByRole("button", { name: "Open console", exact: true }).click();
  await expect(
    page.getByRole("heading", {
      name: "Corrected CSE March 1 · historical replay",
      exact: true,
    }),
  ).toBeVisible();
  await page.getByLabel("Research model").selectOption("cse_march1");
  await page.getByLabel("Maximum flows").fill("1000");
  const submitted = page.waitForResponse(
    (r) => r.url().endsWith("/api/replays") && r.request().method() === "POST",
  );
  await page
    .getByRole("button", { name: "Start historical replay", exact: true })
    .click();
  const response = await submitted;
  expect(response.status()).toBe(202);
  const run = await response.json();
  await expect(
    page.getByRole("row").filter({ hasText: run.id.slice(0, 8) }),
  ).toContainText("completed", {
    timeout: Number(process.env.AUTOSHIELD_E2E_JOB_TIMEOUT_MS ?? "20000"),
  });
  await page
    .getByRole("button", { name: "Model registry", exact: true })
    .click();
  await expect(
    page.getByRole("heading", {
      name: "Versioned model lifecycle",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", {
      name: "cse_march1 · qualified for profile",
      exact: true,
    }),
  ).toBeVisible();
  for (const button of await page
    .getByRole("button", { name: "Approve eligible version" })
    .all())
    await expect(button).toBeDisabled();
  await page.getByLabel("Qualification profile").selectOption("desktop_live");
  await expect(
    page.getByRole("heading", {
      name: "cse_march1 · insufficient evidence",
      exact: true,
    }),
  ).toBeVisible();
  await page.screenshot({
    path: "test-results/registry-evidence.png",
    fullPage: true,
  });
  expect(errors).toEqual([]);
});
test("authenticated console shows evidence, executes real replay and records rejection", async ({
  page,
}) => {
  const token = process.env.AUTOSHIELD_E2E_TOKEN;
  if (!token)
    throw new Error("Set AUTOSHIELD_E2E_TOKEN for the local running server");
  await page.goto("/");
  await page.getByLabel("Local operator access token").fill(token);
  await page.getByRole("button", { name: "Open console", exact: true }).click();
  await expect(
    page.getByText("No qualified live detector", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Start historical replay", exact: true }),
  ).toBeEnabled();
  await page.getByLabel("Maximum flows").fill("10000");
  const submitted = page.waitForResponse(
    (r) => r.url().endsWith("/api/replays") && r.request().method() === "POST",
  );
  await page
    .getByRole("button", { name: "Start historical replay", exact: true })
    .click();
  const run = await (await submitted).json();
  await expect(
    page.getByText("Replay submitted.", { exact: false }),
  ).toBeVisible();
  await expect(
    page.getByRole("row").filter({ hasText: run.id.slice(0, 8) }),
  ).toContainText("completed", {
    timeout: Number(process.env.AUTOSHIELD_E2E_JOB_TIMEOUT_MS ?? "20000"),
  });
  await page
    .getByRole("button", { name: "Network replay", exact: true })
    .click();
  await expect(
    page.getByRole("heading", {
      name: "Completed-flow observations",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Investigate", exact: true }).first(),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "Alerts & review", exact: true })
    .click();
  await expect(
    page.getByRole("button", { name: "Investigate", exact: true }).first(),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "Investigate", exact: true })
    .first()
    .click();
  await expect(
    page.getByLabel("Evidence / source of verification"),
  ).toBeVisible();
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await page
    .getByRole("button", { name: "Model registry", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "flow14", exact: true }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "Check live eligibility", exact: true })
    .first()
    .click();
  await expect(page.getByRole("status")).toContainText("Promotion blocked");
  await page.getByRole("button", { name: "Audit trail", exact: true }).click();
  await expect(
    page.getByText("promotion rejected", { exact: true }).first(),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "Research evidence", exact: true })
    .click();
  await expect(
    page.getByRole("heading", {
      name: "Literature evidence registry",
      exact: true,
    }),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: /SCALA-NIDS/ })).toBeVisible();
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await page.screenshot({
    path: "test-results/console-overview.png",
    fullPage: true,
  });
});

test("bounded reference search exposes results without deployment approval", async ({
  page,
}) => {
  const token = process.env.AUTOSHIELD_E2E_TOKEN;
  if (!token) throw new Error("Set the local operator token");
  await page.goto("/");
  await page.getByLabel("Local operator access token").fill(token);
  await page.getByRole("button", { name: "Open console", exact: true }).click();
  await page
    .getByRole("button", { name: "AutoML laboratory", exact: true })
    .click();
  const run = page.getByRole("button", {
    name: "Run bounded reference job",
    exact: true,
  });
  await page
    .getByLabel("Search algorithm")
    .selectOption("fixed_reference_bank");
  await expect(run).toBeEnabled();
  await run.click();
  await expect(
    page.getByRole("heading", {
      name: "Candidate evidence · completed",
      exact: true,
    }),
  ).toBeVisible({
    timeout: Number(process.env.AUTOSHIELD_E2E_JOB_TIMEOUT_MS ?? "20000"),
  });
  await expect(
    page.getByRole("heading", {
      name: "Later development diagnostic",
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    page.getByText(
      "NOT CERTIFIED: dependent/shifted sample assumptions unverified",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(
    page.getByText("No automatic deployment or constraint relaxation.", {
      exact: true,
    }),
  ).toBeVisible();
  await page.screenshot({
    path: "test-results/reference-search.png",
    fullPage: true,
  });
});
