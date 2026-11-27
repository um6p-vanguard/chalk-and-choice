import { expect, Locator, Page, test } from "@playwright/test";

test.afterEach(async({page})=>{await page.unrouteAll({behavior:"wait"});});
async function session(page:Page){
  await page.context().addCookies([{name:"session_id",value:"563a4931-f603-5302-b0e2-0e71263a5378",url:"http://127.0.0.1:3109",httpOnly:true,sameSite:"Lax"}]);
  await page.route("**/computorium-api/api/v1/**",async(route)=>{
    const url=new URL(route.request().url());
    try{await route.fulfill({response:await route.fetch({url:`http://127.0.0.1:8010${url.pathname}${url.search}`})});}
    catch{await route.abort("failed").catch(()=>{});}
  });
}
async function commit(page:Page,button:Locator){
  const epoch=Number(await page.locator(".author-columns").getAttribute("data-load-epoch"));
  await page.getByLabel("Change reason",{exact:true}).fill("Approved native outcome Chrome check");
  await page.getByLabel("Confirm authoring change",{exact:true}).check();
  const response=page.waitForResponse((r)=>r.url().includes("/authoring/")&&["POST","PATCH"].includes(r.request().method()));
  await button.click();const result=await response;expect(result.status()).toBe(200);
  await expect(page.locator(`.author-columns[data-load-epoch='${epoch+1}']`)).toBeVisible();
  return await result.json();
}
async function fixture(page:Page,course="COMP101"){
  await session(page);await page.goto("/computorium/authoring");
  await page.getByLabel("Catalog course context",{exact:true}).selectOption({label:course});
  await page.getByLabel("Composition for learning outcomes",{exact:true}).selectOption({label:"Composition v2 · published"});
  await expect(page.getByRole("region",{name:"Learning outcome editor"}).getByRole("region",{name:"Authoring coverage"})).toBeVisible();
}
const editor=(page:Page)=>page.getByRole("region",{name:"Learning outcome editor"});

test.describe("real WP04 native outcome authoring",()=>{
  test.skip(!process.env.WP04_LIVE_API_TESTS,"Start the disposable Django/PostgreSQL harness seeded with --outcomes.");

  test("published native examples isolate courses, whole-part tags and refresh/theme state",async({page})=>{
    await fixture(page);
    await expect(editor(page).getByRole("heading",{name:"1. LO-BINARY-REASONING",exact:true})).toBeVisible();
    await expect(editor(page).getByRole("region",{name:"Authoring coverage"})).toContainText("loop_invariant");
    await expect(editor(page).getByRole("button",{name:"Create outcome",exact:true})).toHaveCount(0);
    await page.getByLabel("Catalog course context",{exact:true}).selectOption({label:"COMP201"});
    await page.getByLabel("Composition for learning outcomes",{exact:true}).selectOption({label:"Composition v2 · published"});
    await expect(editor(page).getByRole("heading",{name:"1. LO-ALGORITHM-CORRECTNESS",exact:true})).toBeVisible();
    await expect(editor(page)).not.toContainText("LO-BINARY-REASONING");
    await expect(editor(page).getByRole("region",{name:"Authoring coverage"})).toContainText("Whole task part");
    await page.getByLabel("Appearance",{exact:true}).selectOption("dark");await page.reload();
    await expect(editor(page).getByRole("heading",{name:"1. LO-ALGORITHM-CORRECTNESS",exact:true})).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("data-theme","dark");
    expect(await page.evaluate(()=>Object.keys(localStorage))).toEqual(["holon-theme"]);
    expect(await page.evaluate(()=>Object.keys(sessionStorage))).toEqual([]);
  });

  test("create edit reorder multi-map remove publish and explicit clones use real commands",async({page})=>{
    test.setTimeout(120000);await fixture(page);
    const draft=await commit(page,editor(page).getByRole("button",{name:"Clone to revise outcomes",exact:true}));
    await expect(editor(page).getByRole("form",{name:"New learning outcome",exact:true})).toBeVisible();
    async function create(code:string){const form=editor(page).getByRole("form",{name:"New learning outcome",exact:true});await form.getByLabel("Outcome code",{exact:true}).fill(code);await form.getByLabel("Outcome statement",{exact:true}).fill("Explain local correctness and numerical safeguards.");return commit(page,form.getByRole("button",{name:"Create outcome",exact:true}));}
    await create("LO-CHROME");await create("LO-REMOVE");
    await editor(page).getByText("Edit outcome LO-CHROME",{exact:true}).click();
    const edit=editor(page).getByRole("form",{name:"Edit outcome LO-CHROME",exact:true});
    await edit.getByLabel("Outcome statement",{exact:true}).fill("Revised local reasoning outcome.");
    await commit(page,edit.getByRole("button",{name:"Save outcome",exact:true}));
    await expect(editor(page)).toContainText("Revised local reasoning outcome.");
    await commit(page,editor(page).getByRole("button",{name:"Move LO-CHROME up",exact:true}));
    await expect(editor(page).getByRole("heading",{name:"2. LO-CHROME",exact:true})).toBeVisible();
    const mapping=editor(page).getByRole("form",{name:"Criterion outcome association",exact:true});
    await mapping.getByLabel("Assessment part",{exact:true}).selectOption({label:"Algorithms and numerical reasoning — local outcome criteria · binary-search"});
    await mapping.getByLabel("Criterion or whole part",{exact:true}).selectOption("implementation");
    await mapping.getByLabel("Associate LO-CHROME",{exact:true}).check();
    await mapping.getByLabel("Associate LO-REMOVE",{exact:true}).check();
    const linked=await commit(page,mapping.getByRole("button",{name:"Add association",exact:true}));expect(linked.mapping_ids).toHaveLength(2);
    await mapping.getByLabel("Criterion or whole part",{exact:true}).selectOption("__part__");
    await mapping.getByLabel("Associate LO-CHROME",{exact:true}).check();
    await commit(page,mapping.getByRole("button",{name:"Add association",exact:true}));
    await expect(editor(page).getByRole("region",{name:"Authoring coverage"})).toContainText("Whole task part");
    const remove=editor(page).getByRole("form",{name:"Remove association LO-CHROME implementation",exact:true});
    await remove.getByRole("checkbox").check();await commit(page,remove.getByRole("button",{name:"Remove association",exact:true}));
    const removeOutcome=editor(page).getByRole("form",{name:"Remove outcome LO-REMOVE",exact:true});
    await removeOutcome.getByRole("checkbox").check();await commit(page,removeOutcome.getByRole("button",{name:"Remove outcome LO-REMOVE",exact:true}));
    await expect(editor(page)).not.toContainText("LO-REMOVE");
    const card=page.locator(".version-card").filter({has:page.getByRole("heading",{name:`Composition v${draft.number} · draft`,exact:true})});
    await commit(page,card.getByRole("button",{name:"Publish version",exact:true}));
    await expect(editor(page).getByRole("button",{name:"Create outcome",exact:true})).toHaveCount(0);
    await expect(editor(page)).toContainText("Read-only composition");
    await commit(page,editor(page).getByRole("button",{name:"Clone to revise outcomes",exact:true}));
    await expect(editor(page)).toContainText("Revised local reasoning outcome.");
    await page.getByLabel("Composition for learning outcomes",{exact:true}).selectOption(draft.id);
    await editor(page).getByLabel("Reuse destination course",{exact:true}).selectOption({label:"COMP201"});
    const reused=await commit(page,editor(page).getByRole("button",{name:"Reuse without local outcomes",exact:true}));
    await page.getByLabel("Catalog course context",{exact:true}).selectOption({label:"COMP201"});
    await page.getByLabel("Composition for learning outcomes",{exact:true}).selectOption(reused.id);
    await expect(editor(page)).toContainText("No local outcomes authored");
    await expect(editor(page)).not.toContainText("LO-CHROME");
    await page.reload();await expect(editor(page)).toContainText("No local outcomes authored");
    expect(await page.evaluate(()=>Object.keys(localStorage))).toEqual([]);
  });

  for(const status of [401,403,503])test(`outcome coverage handles ${status}`,async({page})=>{
    await session(page);
    await page.route("**/coverage/**",route=>route.fulfill({status,json:{error:{code:"synthetic-state"}}}));
    await page.route("**/login",route=>route.fulfill({contentType:"text/html",body:"<h1>Central login</h1>"}));
    await page.goto("/computorium/authoring");
    if(status===401){await expect(page).toHaveURL("/login");await expect(page.getByRole("heading",{name:"Central login"})).toBeVisible();}
    else await expect(editor(page).getByRole("alert")).toContainText(status===403?"Access denied":"Temporarily unavailable");
  });
});
