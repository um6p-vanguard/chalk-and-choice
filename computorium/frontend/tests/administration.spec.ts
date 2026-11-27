import { expect, Page, test } from "@playwright/test";

// These tests forward browser requests to the guarded test-only Django server.
// Django permissions, CSRF, transactions, serializers and PostgreSQL are real.
const sessions: Record<number,string> = {1002:"fb4f8021-0b3c-51c2-890c-07f8cae5f7b3",1003:"7d87aca1-2433-5982-94d2-cbfb043d329e",1005:"563a4931-f603-5302-b0e2-0e71263a5378",1007:"3712cfb2-d29a-542b-93f2-3f24e455c513"};
test.afterEach(async({page})=>{ await page.unrouteAll({behavior:"wait"}); });

async function session(page:Page, principal:number) {
  await page.context().addCookies([{ name:"session_id", value:sessions[principal], url:"http://127.0.0.1:3109", httpOnly:true, sameSite:"Lax" }]);
  await page.route("**/computorium-api/api/v1/**",async(route)=>{
    const original=new URL(route.request().url());
    try {
      const response=await route.fetch({url:`http://127.0.0.1:8010${original.pathname}${original.search}`});
      await route.fulfill({response});
    } catch { await route.abort("failed").catch(()=>{}); } // Keep test transport errors free of credential headers.
  });
}

async function action(page:Page,title:string,fields:Record<string,string>={}) {
  await page.getByText(title,{exact:true}).click();
  const form=page.getByRole("form",{name:title,exact:true});
  for(const [label,value] of Object.entries(fields)) {
    const control=form.getByLabel(label,{exact:true});
    if(await control.evaluate((el)=>el.tagName)==="SELECT") await control.selectOption({label:value});
    else await control.fill(value);
  }
  await form.getByLabel("Reason",{exact:true}).fill("Approved Chrome integration check");
  await form.getByRole("checkbox").last().check();
  const response=page.waitForResponse((res)=>res.url().includes("/computorium-api/") && ["POST","PATCH"].includes(res.request().method()));
  const refreshed=page.waitForResponse((res)=>res.url().includes("/audit/") && res.request().method()==="GET");
  await form.getByRole("button",{name:"Confirm change"}).click();
  expect((await response).status()).toBe(200);
  await refreshed;
  await expect(page.getByText("Loading current scope…")).toHaveCount(0);
}

test.describe("real WP02 browser/API workflows",()=>{
  test.skip(!process.env.WP02_LIVE_API_TESTS,"Start the guarded disposable Django browser harness to run these tests.");

  test("unassigned member has no academic operations",async({page})=>{
    await session(page,1003);
    await page.goto("/computorium/administration");
    await expect(page.getByRole("heading",{name:"No courses assigned yet"})).toBeVisible();
    await expect(page.getByText("Enroll known principal",{exact:true})).toHaveCount(0);
  });

  test("section teacher cannot view or mutate the other section",async({page})=>{
    await session(page,1002);
    await page.goto("/computorium/administration");
    await expect(page.getByRole("heading",{name:"Current roster (1)"})).toBeVisible();
    await expect(page.getByText("Other Learner",{exact:true})).toHaveCount(0);
    await expect(page.getByText("Enroll known principal",{exact:true})).toHaveCount(0);
    await expect(page.getByText("Assign teaching grant",{exact:true})).toHaveCount(0);
    await expect(page.getByRole("heading",{name:"TEAM-B — Study team B"})).toHaveCount(0);
    await page.reload();
    await expect(page.getByRole("heading",{name:"Current roster (1)"})).toBeVisible();
  });

  test("mentor sees only assigned group and current eligible members",async({page})=>{
    await session(page,1007);
    await page.goto("/computorium/administration");
    await expect(page.getByRole("heading",{name:"TEAM-A — Study team A"})).toBeVisible();
    await expect(page.getByText("Current eligible members: 1")).toBeVisible();
    await expect(page.getByRole("heading",{name:"TEAM-B — Study team B"})).toHaveCount(0);
    await expect(page.getByText("Assign teaching grant",{exact:true})).toHaveCount(0);
  });

  test("course admin edits sections, enrolls, transfers, grants and manages groups",async({page})=>{
    await session(page,1005);
    await page.goto("/computorium/administration");
    await expect(page.getByRole("heading",{name:"Current roster (2)"})).toBeVisible();
    const code=`CHROME-${Date.now().toString(36)}`;
    await action(page,"Create section",{"Section code":code,"Section title":"Chrome integration section"});
    await expect(page.locator("li").filter({hasText:`${code} — Chrome integration section`}).first()).toBeVisible();
    await action(page,"Enroll known principal",{"Known central principal ID":"1003","Section scope":"A"});
    await expect(page.getByRole("heading",{name:"Current roster (3)"})).toBeVisible();
    await action(page,"Create study group",{"Group code":"CHROME-TEAM","Group title":"Chrome study team","Section scope":"A"});
    await action(page,"Add member to CHROME-TEAM",{"Eligible enrollment":"Unassigned"});
    await action(page,"Assign mentor to CHROME-TEAM",{"Known educator central ID":"1003"});
    await action(page,"Assign teaching grant",{"Known central principal ID":"1003","Section scope":"B","Teaching role":"grader"});
    await action(page,"Revoke teaching grant 1003");
    await action(page,"Revoke mentor 1003");
    await action(page,"Change enrollment for Unassigned",{"Section scope":"B","Enrollment status":"active"});
    const team=page.locator(".group-panel").filter({has:page.getByRole("heading",{name:"CHROME-TEAM — Chrome study team"})});
    await expect(team.getByText("Current eligible members: 0")).toBeVisible();
    await action(page,"Change enrollment for Unassigned",{"Section scope":"B","Enrollment status":"withdrawn"});
    await action(page,"Change enrollment for Unassigned",{"Section scope":"B","Enrollment status":"active"});
    await action(page,"Create learner set",{"Learner set name":"Chrome explicit selection"});
    await action(page,"Select learner for Chrome explicit selection",{"Active enrollment":"Unassigned"});
    await expect(page.getByRole("heading",{name:"Chrome explicit selection (1)"})).toBeVisible();
    await expect(page.locator("li").filter({hasText:"Approved Chrome integration check"}).first()).toBeVisible();
    await page.reload();
    await expect(page.getByRole("heading",{name:"Current roster (3)"})).toBeVisible();
    await page.getByLabel("Authorized offering").selectOption({label:"COMP201 · fall 2026"});
    await expect(page.getByRole("heading",{name:"Current roster (2)"})).toBeVisible();
    await expect(page.getByText("Other Learner",{exact:true})).toHaveCount(0);
    await page.reload();
    await expect(page.getByLabel("Authorized offering")).toContainText("COMP201");
    await page.getByLabel("Appearance").selectOption("dark");
    await expect(page.locator("html")).toHaveAttribute("data-theme","dark");
  });

  test("foreign offering deep link shows a safe scope denial",async({page})=>{
    await session(page,1002);
    await page.goto("/computorium/administration?offering=ffffffff-ffff-4fff-8fff-ffffffffffff");
    await expect(page.locator("p[role=alert]")).toContainText("outside your assigned scope");
    await expect(page.getByText("Enroll known principal",{exact:true})).toHaveCount(0);
  });
});

for(const status of [403,503,409]) test(`admin shell handles safe ${status} state`,async({page})=>{
  await page.route("**/computorium-api/api/v1/context/",(route)=>route.fulfill({status,json:{error:{code:"synthetic-test-state"}}}));
  await page.goto("/computorium/administration");
  await expect(page.locator("p[role=alert]")).toContainText(status===403 ? "Access denied" : status===409 ? "Request conflict" : "Temporarily unavailable");
});
