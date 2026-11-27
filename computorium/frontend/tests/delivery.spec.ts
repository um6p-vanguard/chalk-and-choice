import { expect, test, type Locator, type Page } from "@playwright/test";

const offering = "f419b310-edd2-5d59-9308-3810234dd597";
const actors = {admin:"563a4931-f603-5302-b0e2-0e71263a5378",learner:"e60ee825-8242-5e4e-b7ac-6b283b0cda6b"};

async function session(page:Page, actor:"admin"|"learner") {
  await page.context().addCookies([{name:"session_id",value:actors[actor],url:"http://127.0.0.1:3109",httpOnly:true,sameSite:"Lax"}]);
  await page.route("**/computorium-api/api/v1/**", async route=>{
    const url=new URL(route.request().url());
    try {await route.fulfill({response:await route.fetch({url:`http://127.0.0.1:8010${url.pathname}${url.search}`})});}
    catch {await route.abort("failed").catch(()=>{});}
  });
}

async function commit(page:Page, button:Locator) {
  const epoch=Number(await page.locator("[data-delivery-epoch]").getAttribute("data-delivery-epoch"));
  await page.getByLabel("Delivery change reason",{exact:true}).fill("Approved Chrome release workflow");
  await page.getByLabel("Confirm this delivery change",{exact:true}).check();
  const response=page.waitForResponse(r=>r.url().includes("/delivery/")&&["POST","PATCH"].includes(r.request().method()));
  await button.click();
  const result=await response;
  expect(result.status(),await result.text()).toBe(200);
  await expect(page.locator(`[data-delivery-epoch="${epoch+1}"]`)).toBeVisible();
  return result.json();
}

test.afterEach(async({page})=>{await page.unrouteAll({behavior:"wait"});});
test.describe("real WP05 delivery",()=>{
  test.skip(!process.env.WP05_LIVE_API_TESTS,"Start a seeded disposable Django/PostgreSQL browser harness.");

  test("bind, preview, freeze, distribute, revise, accommodate and revoke", async({page})=>{
    test.setTimeout(60000);
    await session(page,"admin");
    await page.goto(`/computorium/delivery?offering=${offering}`);
    await expect(page.getByRole("heading",{name:"Assessment delivery"})).toBeVisible();
    const offeringPicker=page.getByLabel("Delivery offering",{exact:true});
    await offeringPicker.selectOption({label:"COMP101 · spring 2027 · main"});
    const published=page.getByLabel("Published composition",{exact:true});
    await published.selectOption({label:"Composition v2 · manifest 2"});
    await commit(page,page.getByRole("button",{name:"Bind composition",exact:true}));
    await offeringPicker.selectOption(offering);
    const form=page.getByRole("form",{name:"Audience settings"});
    await form.getByLabel("Audience name").fill("Chrome section A");
    await form.getByRole("checkbox",{name:/section · A/}).check();
    await form.getByRole("checkbox",{name:/group · TEAM-A/}).check();
    await commit(page,form.getByRole("button",{name:"Create audience",exact:true}));
    await page.getByRole("button",{name:"Preview eligible recipients",exact:true}).click();
    await expect(page.getByText(/^[1-9]\d* eligible recipients$/)).toBeVisible();
    await commit(page,page.getByRole("button",{name:"Freeze audience",exact:true}));
    await expect(page.getByText(/Frozen selectors/)).toBeVisible();

    const draft=page.getByRole("form",{name:"New release",exact:true});
    await draft.getByLabel("Release key").fill("chrome-section-a");
    await draft.getByLabel("Bound composition").selectOption({label:"Composition v2 · manifest 2"});
    await draft.getByLabel("Included assessment").selectOption({index:1});
    await draft.getByLabel("Release audience").selectOption({label:"Chrome section A"});
    await draft.getByLabel("Duration in seconds (optional)",{exact:true}).fill("3600");
    const release=await commit(page,draft.getByRole("button",{name:"Create release draft",exact:true}));
    await page.getByRole("button",{name:"Preview release audience",exact:true}).click();
    await expect(page.getByText(/eligible recipients · audience revision/)).toBeVisible();
    const distributed=await commit(page,page.getByRole("button",{name:"Distribute release",exact:true}));
    expect(distributed.added_count).toBeGreaterThan(0);
    await expect(page.getByText(/assigned records in scope/)).toBeVisible();
    await page.getByText("Revise delivery settings",{exact:true}).click();
    const revision=page.getByRole("form",{name:"Revise release schedule"});
    await revision.getByLabel("Attempt limit",{exact:true}).fill("2");
    await commit(page,revision.getByRole("button",{name:"Save schedule revision",exact:true}));
    await expect(page.getByText("Revision 3 · open · window open")).toBeVisible();

    const learner=page.getByRole("button",{name:"Learner · A · assigned",exact:true});
    await learner.click();
    const adjustment=page.getByRole("form",{name:"Recipient accommodation"});
    await adjustment.getByLabel("Extra duration seconds",{exact:true}).fill("300");
    await adjustment.getByLabel("Deadline extension seconds",{exact:true}).fill("600");
    await commit(page,adjustment.getByRole("button",{name:"Apply accommodation",exact:true}));
    await learner.click();
    await expect(page.getByText(/3900 seconds/)).toBeVisible();
    await commit(page,page.getByRole("button",{name:"Revoke recipient access",exact:true}));
    await expect(page.getByRole("button",{name:"Learner · A · revoked",exact:true})).toBeVisible();
    await page.getByLabel("Appearance",{exact:true}).selectOption("dark");
    await page.reload();
    await expect(page.getByLabel("Release to manage")).toHaveValue(release.id);
    await expect(page.locator("html")).toHaveAttribute("data-theme","dark");
    expect(await page.evaluate(()=>Object.keys(localStorage))).toEqual(["holon-theme"]);
    expect(await page.evaluate(()=>Object.keys(sessionStorage))).toEqual([]);
  });

  test("multi-course learner list and refreshed detail show only assigned public content",async({page})=>{
    await session(page,"learner");
    await page.goto("/computorium/releases");
    await expect(page.getByRole("button",{name:"View COMP101 release",exact:true})).toHaveCount(1);
    await expect(page.getByRole("button",{name:"View COMP201 release",exact:true})).toHaveCount(1);
    await page.getByRole("button",{name:"View COMP201 release",exact:true}).click();
    await expect(page.getByText(/COMP201 · fall 2026 · assigned section N/)).toBeVisible();
    await expect(page.getByText("Not yet available to take.",{exact:true})).toBeVisible();
    await page.reload();
    await expect(page.getByText(/COMP201 · fall 2026 · assigned section N/)).toBeVisible();
    await expect(page.getByRole("button",{name:/^(Start|Submit)$/})).toHaveCount(0);
    await expect(page.locator("main")).not.toContainText("1.41421356237");
  });
});

for(const status of [401,403,503])test(`learner release fault ${status}`,async({page})=>{
  await page.route("**/computorium-api/api/v1/**",route=>route.fulfill({status,json:{error:{code:"synthetic-state"}}}));
  await page.route("**/login",route=>route.fulfill({contentType:"text/html",body:"<h1>Central login</h1>"}));
  await page.goto("/computorium/releases");
  if(status===401) await expect(page).toHaveURL("/login");
  else await expect(page.locator("main").getByRole("alert")).toContainText(status===403?"Access denied":"Temporarily unavailable");
});
