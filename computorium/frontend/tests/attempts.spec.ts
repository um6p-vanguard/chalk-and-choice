import { expect, test, type Page } from "@playwright/test";

const learner = "e60ee825-8242-5e4e-b7ac-6b283b0cda6b";

async function session(page: Page) {
  await page.context().addCookies([{name:"session_id",value:learner,url:"http://127.0.0.1:3109",httpOnly:true,sameSite:"Lax"}]);
  await page.route("**/computorium-api/api/v1/**",async route=>{
    const url=new URL(route.request().url());
    try {await route.fulfill({response:await route.fetch({url:`http://127.0.0.1:8010${url.pathname}${url.search}`})});}
    catch {await route.abort("failed").catch(()=>{});}
  });
}

async function open(page: Page, course: string, title = "Response practice") {
  await session(page);
  await page.goto("/computorium/releases");
  const card=page.getByRole("article").filter({has:page.getByRole("heading",{name:title,exact:true})}).filter({hasText:course});
  await card.getByRole("button",{name:`View ${course} release`,exact:true}).click();
  await page.getByRole("link",{name:"Open assessment workspace",exact:true}).click();
  await expect(page.getByRole("heading",{name:title,level:1,exact:true})).toBeVisible();
}

function saved(page: Page, revision: number) {
  return expect(page.locator(".attempt-panel").getByText(new RegExp(`Saved revision ${revision} ·`))).toBeVisible();
}

test.afterEach(async ({page})=>{ await page.unrouteAll({behavior:"wait"}); });
test.describe("WP06 real learner attempts",()=>{
  test.skip(!process.env.WP06_LIVE_API_TESTS,"Run against the disposable Django harness with WP06 fixtures.");

  test("start, save five supported types, refresh, review and submit once",async({page})=>{
    await open(page,"COMP101");
    await expect(page.getByText("No attempts started.",{exact:true})).toBeVisible();
    await page.getByRole("button",{name:"Start attempt",exact:true}).click();
    await saved(page,1);
    await expect(page.getByText(/Captured deadline/)).toBeVisible();
    const attemptUrl=page.url();
    await page.getByRole("textbox",{name:"Numeric response",exact:true}).fill("-0.250");
    await expect(page.getByText("Unsaved changes",{exact:true})).toBeVisible();
    await page.getByRole("button",{name:"Save response",exact:true}).click();
    await saved(page,2);
    await page.getByLabel("Appearance",{exact:true}).selectOption("dark");
    await page.reload();
    await expect(page).toHaveURL(attemptUrl);
    await expect(page.locator("html")).toHaveAttribute("data-theme","dark");
    await expect(page.getByRole("textbox",{name:"Numeric response",exact:true})).toHaveValue("-0.25");

    await page.getByRole("button",{name:"Question 2",exact:true}).click();
    await page.getByRole("radio",{name:"Record a candidate result",exact:true}).check();
    await page.getByRole("button",{name:"Save response",exact:true}).click();
    await saved(page,3);
    await page.getByRole("button",{name:"Question 3",exact:true}).click();
    await page.getByRole("checkbox",{name:"Check stopping conditions",exact:true}).check();
    await page.getByRole("checkbox",{name:"Check input bounds",exact:true}).check();
    await page.getByRole("button",{name:"Save response",exact:true}).click();
    await saved(page,4);
    await page.getByRole("button",{name:"Question 4",exact:true}).click();
    await page.getByRole("textbox",{name:"Text response",exact:true}).fill("  My saved method.  ");
    await page.getByRole("button",{name:"Save response",exact:true}).click();
    await saved(page,5);
    await page.getByRole("button",{name:"Question 5",exact:true}).click();
    await page.getByRole("textbox",{name:"Structured response (JSON)",exact:true}).fill("[[1,2],[3,4]]");
    await page.getByRole("button",{name:"Save response",exact:true}).click();
    await saved(page,6);
    await page.getByRole("button",{name:"Release summary",exact:true}).click();
    await page.getByRole("button",{name:"Resume attempt 1",exact:true}).click();
    await expect(page).toHaveURL(attemptUrl);
    await page.getByRole("button",{name:"Review responses",exact:true}).click();
    await expect(page.getByText("My saved method.",{exact:true})).toBeVisible();
    await expect(page.getByRole("button",{name:"Submit attempt",exact:true})).toBeDisabled();
    await page.getByRole("checkbox",{name:"Confirm final submission",exact:true}).check();
    await page.getByRole("button",{name:"Submit attempt",exact:true}).click();
    await expect(page.getByText("Awaiting evaluation",{exact:true})).toBeVisible();
    await page.reload();
    await expect(page.getByText("Awaiting evaluation",{exact:true})).toBeVisible();
    await expect(page.getByRole("button",{name:"Save response",exact:true})).toHaveCount(0);
    await expect(page.getByRole("button",{name:"Submit attempt",exact:true})).toHaveCount(0);
    await page.getByRole("button",{name:"Release summary",exact:true}).click();
    await expect(page.getByRole("button",{name:"Attempt 1 · submitted",exact:true})).toBeVisible();
    expect(await page.evaluate(()=>Object.keys(localStorage))).toEqual(["holon-theme"]);
    expect(await page.evaluate(()=>Object.keys(sessionStorage))).toEqual([]);
  });

  test("COMP201 has independent policy and stale tabs reload the committed response",async({page,context})=>{
    await open(page,"COMP201");
    await page.getByRole("button",{name:"Start attempt",exact:true}).click();
    await saved(page,1);
    await expect(page.getByText(/Time remaining 4[45]m/)).toBeVisible();
    const second=await context.newPage();
    try {
      await session(second);
      await second.goto(page.url());
      await saved(second,1);
      await page.getByRole("textbox",{name:"Numeric response",exact:true}).fill("0");
      await page.getByRole("button",{name:"Save response",exact:true}).click();
      await saved(page,2);
      await second.getByRole("textbox",{name:"Numeric response",exact:true}).fill("9");
      await second.getByRole("button",{name:"Save response",exact:true}).click();
      await expect(second.locator("main").getByRole("alert")).toContainText("Another tab changed this attempt.");
      await second.getByRole("button",{name:"Reload saved work",exact:true}).click();
      await saved(second,2);
      await expect(second.getByRole("textbox",{name:"Numeric response",exact:true})).toHaveValue("0");
    } finally {await second.unrouteAll({behavior:"wait"});await second.close();}
  });

  test("artifact-backed assessment has an explicit unavailable state",async({page})=>{
    await open(page,"COMP101","Algorithms and numerical reasoning — local outcome criteria");
    await expect(page.getByText("This assessment includes an artifact question that is unavailable for submission.",{exact:true})).toBeVisible();
    await expect(page.getByRole("button",{name:"Start attempt",exact:true})).toHaveCount(0);
  });
});

for (const status of [401,403,503]) test(`WP06 workspace fault ${status}`,async({page})=>{
  await page.route("**/computorium-api/api/v1/**",route=>route.fulfill({status,json:{error:{code:"synthetic-state"}}}));
  await page.route("**/login",route=>route.fulfill({contentType:"text/html",body:"<h1>Central login</h1>"}));
  await page.goto("/computorium/releases/00000000-0000-0000-0000-000000000001");
  if (status===401) await expect(page).toHaveURL("/login");
  else await expect(page.locator("main").getByRole("alert")).toContainText(status===403?"Access denied":"Temporarily unavailable");
});
