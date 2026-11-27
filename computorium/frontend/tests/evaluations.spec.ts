import { expect, test, type Page } from "@playwright/test";

const apiOrigin = process.env.WP09_BROWSER_API_ORIGIN || "http://127.0.0.1:8010";
const learner = "e60ee825-8242-5e4e-b7ac-6b283b0cda6b";
const courseAdmin = "563a4931-f603-5302-b0e2-0e71263a5378";

async function session(page: Page, root: string, actor: string) {
  await page.context().addCookies([{name:"session_id", value:actor, url:root, httpOnly:true, sameSite:"Lax"}]);
  await page.route("**/computorium-api/api/v1/**", async route => {
    const url = new URL(route.request().url());
    await route.fulfill({response:await route.fetch({url:apiOrigin + url.pathname + url.search})});
  });
}

test.describe.serial("WP09 real native evaluation", () => {
  test.skip(process.env.WP09_LIVE_API_TESTS !== "1", "Requires synthetic WP09 owner and PostgreSQL fixtures.");

  test("educator reviews the frozen rubric and appends a correction", async ({page, baseURL}) => {
    await session(page, baseURL!, courseAdmin);
    await page.goto("/computorium/reviews");
    await page.getByRole("button", {name:/COMP101 · Native evaluation practice · Attempt 1 · Question 3/}).click();
    await expect(page.getByText("Verify residual at each iteration.",{exact:true})).toBeVisible();
    await expect(page.getByText(/Evaluation 1 · Needs manual review/)).toBeVisible();
    await expect(page.getByText("Failure analysis",{exact:false})).toHaveCount(0);
    await page.getByRole("button",{name:"Load private marking"}).click();
    await expect(page.getByText("Failure analysis · Unscored",{exact:true})).toBeVisible();
    await page.getByRole("combobox",{name:"Decision",exact:true}).selectOption("adjust");
    await page.getByLabel("Score",{exact:true}).fill("1.25");
    await page.getByLabel("Reason",{exact:true}).fill("First marker decision");
    await page.getByRole("button",{name:"Record decision"}).click();
    await expect(page.getByText("Review decision recorded.",{exact:true})).toBeVisible();
    await expect(page.getByText(/Evaluation 1 · Evaluated · 1.2500/)).toBeVisible();
    await expect(page.getByText("Verification reasoning · Unscored",{exact:true})).toBeVisible();
    await page.getByLabel("Score",{exact:true}).fill("1.50");
    await page.getByLabel("Reason",{exact:true}).fill("Corrected marker decision");
    await page.getByRole("button",{name:"Record decision"}).click();
    await expect(page.getByText(/Evaluation 1 · Evaluated · 1.5000/)).toBeVisible();
    await expect(page.getByText("First marker decision",{exact:true})).toBeVisible();
    await expect(page.getByText("Corrected marker decision",{exact:true})).toBeVisible();
  });

  test("learner sees released numerical feedback without private marking", async ({page, baseURL}) => {
    await session(page, baseURL!, learner);
    await page.goto("/computorium/releases");
    const card = page.getByRole("article").filter({hasText:"COMP101"})
      .filter({has:page.getByRole("heading",{name:"Native evaluation practice",exact:true})});
    await card.getByRole("button",{name:"View COMP101 release",exact:true}).click();
    await page.getByRole("link",{name:"Open assessment workspace",exact:true}).click();
    await page.getByRole("button",{name:"Attempt 1 · submitted",exact:true}).click();
    await expect(page.getByText("Evaluated",{exact:true})).toBeVisible();
    const feedback = page.getByRole("region",{name:"Evaluation feedback"});
    await expect(feedback.getByText(/Residual tolerance · 2.0000/)).toBeVisible();
    await expect(feedback.getByText(/Failure analysis|First marker decision|Corrected marker decision|correct_ids/)).toHaveCount(0);
    await expect(page.getByRole("button",{name:"Submit attempt"})).toHaveCount(0);
  });

  test("educator opens a new generation and reads the prior decision history", async ({page, baseURL}) => {
    await session(page, baseURL!, courseAdmin);
    await page.goto("/computorium/reviews");
    await page.getByRole("combobox",{name:"Queue",exact:true}).selectOption("all");
    await page.getByRole("button",{name:/COMP101 · Native evaluation practice · Attempt 1 · Question 3/}).click();
    await page.getByRole("button",{name:"Load private marking"}).click();
    await page.getByText("Request a new evaluation generation",{exact:true}).click();
    await page.getByLabel("Reason for regrade",{exact:true}).fill("Synthetic regrade for provenance");
    await page.getByRole("button",{name:"Request regrade",exact:true}).click();
    const picker = page.getByRole("combobox",{name:"Evaluation generation"});
    await expect(picker).toBeVisible();
    await picker.selectOption({label:"Generation 2 · current"});
    await expect(page.getByText(/Evaluation 2 · Needs manual review/)).toBeVisible();
    await picker.selectOption({label:"Generation 1"});
    await expect(page.getByText(/Evaluation 1 · Evaluated · 1.5000/)).toBeVisible();
    await expect(page.getByRole("button",{name:"Record decision",exact:true})).toHaveCount(0);
  });
});
