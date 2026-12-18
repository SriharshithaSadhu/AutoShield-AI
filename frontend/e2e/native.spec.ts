import { test, expect } from "@playwright/test";
for (const algorithm of ["fixed_reference_bank", "mopso", "random"]) {
test(`approved Native16 ${algorithm} job remains unqualified`, async ({page}) => {
  test.setTimeout(60000);
  test.skip(process.env.AUTOSHIELD_E2E_NATIVE !== "1", "Operator-approved native dataset not configured for this run");
  const errors:string[]=[];page.on("pageerror",e=>errors.push(e.message));
  await page.goto("/");
  await page.getByLabel("Local operator access token").fill(process.env.AUTOSHIELD_E2E_TOKEN!);
  await page.getByRole("button",{name:"Open console",exact:true}).click();
  console.log("native QA step: logged_in");
  await page.getByRole("button",{name:"AutoML laboratory",exact:true}).click();
  console.log("native QA step: laboratory");
  await page.getByLabel("Representation",{exact:true}).selectOption("autoshield_native16_v1");
  console.log("native QA step: native_selected");
  await expect(page.getByLabel("Approved native manifest")).toHaveValue(/^[a-f0-9]{64}$/);
  console.log("native QA step: manifest_verified");
  await page.getByLabel("Search algorithm").selectOption(algorithm);
  if (algorithm !== "fixed_reference_bank") await page.getByLabel("Unique candidate budget").fill("2");
  console.log("native QA step: reference_selected");
  await page.getByRole("button",{name:algorithm === "fixed_reference_bank" ? "Run bounded reference job" : "Run bounded optimizer job",exact:true}).click();
  await expect(page.getByRole("heading",{name:"Candidate evidence · completed",exact:true})).toBeVisible({timeout:45000});
  await expect(page.getByRole("img",{name:"Candidate quality and model size projection"})).toBeVisible();
  await expect(page.getByRole("heading",{name:"Persistent search history",exact:true}).locator("..").getByRole("row").filter({hasText:algorithm+" /"})).toContainText("completed");
  expect(errors).toEqual([]);
  await page.screenshot({path:`test-results/native-automl-${algorithm}.png`,fullPage:true});
});

}

test("native job cancellation stops the owned worker without promotion", async ({page}) => {
  test.setTimeout(60000);
  test.skip(process.env.AUTOSHIELD_E2E_NATIVE !== "1", "Approved native source required");
  await page.goto("/");
  await page.getByLabel("Local operator access token").fill(process.env.AUTOSHIELD_E2E_TOKEN!);
  await page.getByRole("button",{name:"Open console",exact:true}).click();
  await page.getByRole("button",{name:"AutoML laboratory",exact:true}).click();
  await page.getByLabel("Representation",{exact:true}).selectOption("autoshield_native16_v1");
  await page.getByLabel("Search algorithm").selectOption("mopso");
  await page.getByLabel("Unique candidate budget").fill("16");
  await page.getByRole("button",{name:"Run bounded optimizer job",exact:true}).click();
  await page.getByRole("button",{name:"Request cancellation",exact:true}).first().click();
  await expect(page.getByRole("heading",{name:"Candidate evidence · cancelled",exact:true})).toBeVisible({timeout:45000});
  await expect(page.getByText("No qualified live detector",{exact:true})).toBeVisible();
});
