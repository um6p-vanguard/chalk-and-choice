import { expect, Locator, Page, test } from "@playwright/test";

const cookies:Record<number,string>={1005:"563a4931-f603-5302-b0e2-0e71263a5378",1003:"7d87aca1-2433-5982-94d2-cbfb043d329e"};
test.afterEach(async({page})=>{await page.unrouteAll({behavior:"wait"});});
async function session(page:Page,id=1005){
  await page.context().addCookies([{name:"session_id",value:cookies[id],url:"http://127.0.0.1:3109",httpOnly:true,sameSite:"Lax"}]);
  await page.route("**/computorium-api/api/v1/**",async(route)=>{
    const url=new URL(route.request().url());
    try{const response=await route.fetch({url:`http://127.0.0.1:8010${url.pathname}${url.search}`});await route.fulfill({response});}
    catch{await route.abort("failed").catch(()=>{});}
  });
}

async function commit(page:Page,button:Locator){
  const epoch=Number(await page.locator(".author-columns").getAttribute("data-load-epoch"));
  await page.getByLabel("Change reason",{exact:true}).fill("Approved real Chrome authoring check");
  await page.getByLabel("Confirm authoring change",{exact:true}).check();
  const result=page.waitForResponse((r)=>r.url().includes("/authoring/")&&["POST","PATCH"].includes(r.request().method()));
  await button.click();const response=await result;
  expect(response.status()).toBe(200);
  await expect(page.locator(`.author-columns[data-load-epoch='${epoch+1}']`)).toBeVisible();
  return await response.json();
}

test.describe("real WP03 authoring",()=>{
  test.skip(!process.env.WP03_LIVE_API_TESTS,"Start the synthetic-identity-only Django harness on fresh WP03 fixture data.");

  test("curriculum grant is required independently of service and academic roles",async({page})=>{
    await session(page,1003);await page.goto("/computorium/authoring");
    await expect(page.getByRole("heading",{name:"No authoring grants assigned"})).toBeVisible();
    await expect(page.getByRole("button",{name:"Create question draft"})).toHaveCount(0);
  });

  test("author drafts, previews, publishes, assembles and composes without delivery",async({page})=>{
    test.setTimeout(90000);
    await session(page);await page.goto("/computorium/authoring");
    await expect(page.getByRole("heading",{name:"Question versions",exact:true})).toBeVisible();
    const key=`chrome-search-${Date.now().toString(36)}`,title=`Chrome assessment ${Date.now().toString(36)}`;
    const questionPanel=page.locator(".admin-panel").filter({has:page.getByRole("heading",{name:"Question versions",exact:true})});
    await page.getByLabel("Question stable key",{exact:true}).fill(key);
    await page.getByLabel("Question prompt",{exact:true}).fill("## Binary search\nExplain $O(\\log n)$.\n```python\n# manual review only\n```\n<script>window.untrusted=true</script>");
    await page.getByRole("button",{name:"Validate contract",exact:true}).click();
    await expect(page.getByText("Draft contract is valid. Automatic code publication remains unavailable.",{exact:true})).toBeVisible();
    const created=await commit(page,page.getByRole("button",{name:"Create question draft",exact:true}));
    await page.getByRole("button",{name:"Load authorized marking",exact:true}).click();
    await expect(page.getByText("Marking loaded under explicit curriculum and course authorization.",{exact:true})).toBeVisible();
    await page.getByLabel("Question prompt",{exact:true}).fill("## Binary search revised\nExplain $O(\\log n)$.\n```python\n# manual review only\n```");
    await commit(page,page.getByRole("button",{name:"Save draft changes",exact:true}));
    await expect(questionPanel.locator(".katex").first()).toBeVisible();
    await expect(questionPanel.locator(".content-preview script")).toHaveCount(0);
    await expect(questionPanel.locator("pre code")).toContainText("manual review only");
    await commit(page,questionPanel.getByRole("button",{name:"Publish version",exact:true}));
    const checksum=await questionPanel.getByText(/^Public checksum /).textContent();
    const form=page.getByRole("form",{name:"Assessment draft",exact:true});
    await page.getByLabel("Assessment stable key",{exact:true}).fill(`assessment-${key}`);
    await page.getByLabel("Assessment title",{exact:true}).fill(title);
    await page.getByLabel("Assessment instructions",{exact:true}).fill("Explain reasoning and boundaries. Published content only.");
    await page.getByLabel("Published question",{exact:true}).selectOption({label:`${key} · v1`});
    await form.getByRole("button",{name:"Add part",exact:true}).click();
    await expect(form.getByText("Calculated assessment maximum: 5.0000",{exact:true})).toBeVisible();
    await form.getByLabel("Part 1 maximum",{exact:true}).fill("6.0000");
    await expect(form.getByRole("button",{name:"Create assessment draft",exact:true})).toBeDisabled();
    await form.getByLabel("Part 1 maximum",{exact:true}).fill("5.0000");
    await commit(page,form.getByRole("button",{name:"Create assessment draft",exact:true}));
    const assessment=page.locator(".version-card").filter({has:page.getByRole("heading",{name:`${title} · v1 · draft`,exact:true})});
    await commit(page,assessment.getByRole("button",{name:"Publish version",exact:true}));
    const publishedAssessment=page.locator(".version-card").filter({has:page.getByRole("heading",{name:`${title} · v1 · published`,exact:true})});
    await commit(page,publishedAssessment.getByRole("button",{name:"Clone new draft",exact:true}));
    await page.getByLabel("Assessment title",{exact:true}).fill(`${title} revised`);
    await expect(page.getByRole("button",{name:"Save assessment draft",exact:true})).toBeEnabled();
    await commit(page,page.getByRole("button",{name:"Save assessment draft",exact:true}));
    const revisedAssessment=page.locator(".version-card").filter({has:page.getByRole("heading",{name:`${title} revised · v2 · draft`,exact:true})});
    await commit(page,revisedAssessment.getByRole("button",{name:"Publish version",exact:true}));
    const resourceTitle=`Reading ${key}`;
    await page.getByLabel("Resource stable key",{exact:true}).fill(`reading-${key}`);
    await page.getByLabel("Resource title",{exact:true}).fill(resourceTitle);
    await page.getByLabel("Resource body",{exact:true}).fill("Safe **Markdown** and $x^2$.");
    await commit(page,page.getByRole("button",{name:"Create resource draft",exact:true}));
    const reading=page.locator(".version-card").filter({has:page.getByRole("heading",{name:`${resourceTitle} · v1 · draft`,exact:true})});
    await commit(page,reading.getByRole("button",{name:"Publish version",exact:true}));
    const publishedReading=page.locator(".version-card").filter({has:page.getByRole("heading",{name:`${resourceTitle} · v1 · published`,exact:true})});
    await commit(page,publishedReading.getByRole("button",{name:"Clone new draft",exact:true}));
    await page.getByLabel("Resource body",{exact:true}).fill("Revised safe resource $x^3$.");
    await commit(page,page.getByRole("button",{name:"Save resource draft",exact:true}));
    const revisedReading=page.locator(".version-card").filter({has:page.getByRole("heading",{name:`${resourceTitle} · v2 · draft`,exact:true})});
    await commit(page,revisedReading.getByRole("button",{name:"Publish version",exact:true}));
    await page.getByLabel("Catalog course context",{exact:true}).selectOption({label:"COMP101"});
    await expect(page.locator(".author-columns")).toBeVisible();
    await page.getByLabel(`Include ${title} v1`,{exact:true}).check();
    await page.getByLabel(`Include resource ${resourceTitle} v2`,{exact:true}).check();
    const content=await commit(page,page.getByRole("button",{name:"Create course composition",exact:true}));
    const composition=page.locator(".version-card").filter({has:page.getByRole("heading",{name:`Composition v${content.number} · draft`,exact:true})});
    await commit(page,composition.getByRole("button",{name:"Publish version",exact:true}));
    await expect(page.getByRole("heading",{name:`Composition v${content.number} · published`,exact:true})).toBeVisible();
    const publishedContent=page.locator(".version-card").filter({has:page.getByRole("heading",{name:`Composition v${content.number} · published`,exact:true})});
    const clone=await commit(page,publishedContent.getByRole("button",{name:"Clone new draft",exact:true}));
    await page.getByLabel(`Include resource ${resourceTitle} v2`,{exact:true}).uncheck();
    await commit(page,page.getByRole("button",{name:"Save course composition",exact:true}));
    const revisedContent=page.locator(".version-card").filter({has:page.getByRole("heading",{name:`Composition v${clone.number} · draft`,exact:true})});
    await commit(page,revisedContent.getByRole("button",{name:"Publish version",exact:true}));
    await commit(page,questionPanel.getByRole("button",{name:"Clone new draft",exact:true}));
    await page.getByLabel("Question",{exact:true}).selectOption({label:`${key} · v1 · published`});
    await commit(page,questionPanel.getByRole("button",{name:"Retire version",exact:true}));
    expect(await questionPanel.getByText(/^Public checksum /).textContent()).toBe(checksum);
    await page.getByLabel("Appearance",{exact:true}).selectOption("dark");
    await page.reload();await expect(page.getByRole("heading",{name:"Content authoring",exact:true})).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("data-theme","dark");
    expect((await page.evaluate(()=>localStorage.getItem("holon-theme")))).toBe("dark");
    // The only persisted client state is appearance; marking never enters storage.
    expect(await page.evaluate(()=>Object.keys(localStorage))).toEqual(["holon-theme"]);
    expect(created.id).toBeTruthy();
  });

  test("numeric and MCQ forms validate typed marking without exposing answers in previews",async({page})=>{
    await session(page);await page.goto("/computorium/authoring");
    await expect(page.getByRole("heading",{name:"Question versions",exact:true})).toBeVisible();
    const panel=page.locator(".admin-panel").filter({has:page.getByRole("heading",{name:"Question versions",exact:true})});
    for(const kind of ["numeric","mcq"]){
      await page.getByLabel("Question",{exact:true}).selectOption("");
      await page.getByLabel("Question kind",{exact:true}).selectOption(kind);
      await page.getByLabel("Question stable key",{exact:true}).fill(`${kind}-chrome-${Date.now().toString(36)}`);
      await page.getByLabel("Question prompt",{exact:true}).fill(kind==="numeric"?"State the numerical approximation.":"Select the asymptotic complexity.");
      if(kind==="numeric"){
        await page.getByLabel("Private numeric answer",{exact:true}).fill("2.718281828");
        await page.getByLabel("Absolute tolerance",{exact:true}).fill("-0.1");
        await page.getByRole("button",{name:"Validate contract",exact:true}).click();
        await expect(panel.getByText(/finite decimal strings/)).toBeVisible();
        await page.getByLabel("Absolute tolerance",{exact:true}).fill("0.0001");
      }else{
        await page.getByLabel("Choice definitions",{exact:true}).fill("opaque-first|Logarithmic\nopaque-second|Linear");
        await page.getByLabel("Private correct IDs",{exact:true}).fill("opaque-first");
      }
      await commit(page,page.getByRole("button",{name:"Create question draft",exact:true}));
      await commit(page,panel.getByRole("button",{name:"Publish version",exact:true}));
      expect(await panel.locator(".content-preview").allTextContents()).not.toContain("2.718281828");
      expect(await page.evaluate(()=>Object.keys(localStorage))).toEqual([]);
    }
  });
});

for(const status of [403,503])test(`authoring handles safe ${status} state`,async({page})=>{
  await page.route("**/computorium-api/api/v1/context/",(route)=>route.fulfill({status,json:{error:{code:"synthetic-test-state"}}}));
  await page.goto("/computorium/authoring");
  await expect(page.locator("p[role=alert]")).toContainText(status===403?"Access denied":"Temporarily unavailable");
});
