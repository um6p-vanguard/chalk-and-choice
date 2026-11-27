import { expect, test, type Page } from "@playwright/test";

const learner = "e60ee825-8242-5e4e-b7ac-6b283b0cda6b";
const paint = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAwAAAAICAIAAABChommAAAAFElEQVR4nGPkSQhhIASYCKoY9ooA5qAA0Ahd7NAAAAAASUVORK5CYII=","base64");

async function session(page:Page) {
  await page.context().addCookies([{name:"session_id",value:learner,url:"http://127.0.0.1:3109",httpOnly:true,sameSite:"Lax"}]);
  await page.route("**/computorium-api/api/v1/**",async route=>{
    const url=new URL(route.request().url());
    try {await route.fulfill({response:await route.fetch({url:`http://127.0.0.1:8010${url.pathname}${url.search}`})});}
    catch {await route.abort("failed").catch(()=>{});}
  });
}

async function open(page:Page, course:string) {
  await session(page);
  await page.goto("/computorium/releases");
  const card=page.getByRole("article").filter({has:page.getByRole("heading",{name:"Artifact practice",exact:true})}).filter({hasText:course});
  await card.getByRole("button",{name:`View ${course} release`,exact:true}).click();
  await page.getByRole("link",{name:"Open assessment workspace",exact:true}).click();
  await page.getByRole("button",{name:"Start attempt",exact:true}).click();
  await expect(page.locator(".attempt-panel").getByText(/Saved revision 1 ·/)).toBeVisible();
}

function revision(page:Page,value:number) {
  return expect(page.locator(".attempt-panel").getByText(new RegExp(`Saved revision ${value} ·`))).toBeVisible();
}

async function stage(page:Page,name:string,expected=200) {
  const response=page.waitForResponse(r=>r.url().includes("/artifacts/?") && r.request().method()==="POST");
  await page.getByRole("button",{name,exact:true}).click();
  const result=await response;
  expect(result.status(),await result.text()).toBe(expected);
  return result.json();
}

test.afterEach(async({page})=>{await page.unrouteAll({behavior:"wait"});});

test.describe("WP07 real private artifacts",()=>{
  test.skip(!process.env.WP07_LIVE_API_TESTS,"Run with the private storage fixture and disposable Django server.");

  test("mixed assessment stages source, file and plot, restores them, then retains them on submit",async({page})=>{
    await open(page,"COMP101");
    await page.getByRole("textbox",{name:"Source code",exact:true}).fill("# own source\nreturn 0");
    await stage(page,"Upload source");
    await revision(page,1);
    await page.getByRole("button",{name:"Save artifact response",exact:true}).click();
    await revision(page,2);
    await page.reload();
    await expect(page.getByRole("textbox",{name:"Source code",exact:true})).toHaveValue("# own source\nreturn 0");
    await page.getByRole("button",{name:"Question 2",exact:true}).click();
    await page.getByLabel("Response file",{exact:true}).setInputFiles({name:"observations.csv",mimeType:"text/csv",buffer:Buffer.from("value,units\n1,meters\n")});
    await stage(page,"Upload file");
    await page.getByRole("button",{name:"Save artifact response",exact:true}).click();
    await revision(page,3);
    await page.getByRole("button",{name:"Question 3",exact:true}).click();
    const source=page.getByRole("textbox",{name:"Source code",exact:true});
    await source.fill("# plot source A");
    const a=await stage(page,"Upload source");
    await page.getByLabel("PNG file",{exact:true}).setInputFiles({name:"figure.png",mimeType:"image/png",buffer:paint});
    const stale=await stage(page,"Upload PNG");
    expect(stale.source_artifact_id).toBe(a.id);
    const preview=page.getByRole("img",{name:"Validated PNG preview",exact:true});
    await expect.poll(()=>preview.evaluate((img:HTMLImageElement)=>img.naturalWidth)).toBe(12);
    await source.fill("# plot source B");
    await expect(page.getByText(/PNG belongs to an earlier source/)).toBeVisible();
    await expect(page.getByRole("button",{name:"Save artifact response",exact:true})).toBeDisabled();
    const b=await stage(page,"Upload source");
    expect(b.id).not.toBe(a.id);
    await expect(page.getByRole("button",{name:"Save artifact response",exact:true})).toBeDisabled();
    await page.getByLabel("PNG file",{exact:true}).setInputFiles({name:"updated.png",mimeType:"image/png",buffer:paint});
    const current=await stage(page,"Upload PNG");
    expect(current.source_artifact_id).toBe(b.id);
    await page.getByRole("button",{name:"Save artifact response",exact:true}).click();
    await revision(page,4);
    await page.getByRole("button",{name:"Question 4",exact:true}).click();
    await page.getByRole("textbox",{name:"Numeric response",exact:true}).fill("-1.250");
    await page.getByRole("button",{name:"Save response",exact:true}).click();
    await revision(page,5);
    await page.getByRole("button",{name:"Review responses",exact:true}).click();
    await expect(page.getByRole("link",{name:"Download observations.csv",exact:true})).toBeVisible();
    await page.getByRole("checkbox",{name:"Confirm final submission",exact:true}).check();
    await page.getByRole("button",{name:"Submit attempt",exact:true}).click();
    await expect(page.getByText("Awaiting evaluation",{exact:true})).toBeVisible();
    const download=page.waitForEvent("download");
    await page.getByRole("link",{name:"Download observations.csv",exact:true}).click();
    const file=await download;
    expect(file.suggestedFilename()).toBe("observations.csv");
    const stream=await file.createReadStream();
    const chunks:Buffer[]=[];
    for await(const chunk of stream)chunks.push(Buffer.from(chunk));
    expect(Buffer.concat(chunks).toString()).toBe("value,units\n1,meters\n");
    await page.getByLabel("Appearance",{exact:true}).selectOption("dark");
    await page.reload();
    await expect(page.getByText("Awaiting evaluation",{exact:true})).toBeVisible();
    await expect(page.getByRole("link",{name:"Download source.py",exact:true})).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("data-theme","dark");
    expect(await page.evaluate(()=>Object.keys(localStorage))).toEqual(["holon-theme"]);
    expect(await page.evaluate(()=>Object.keys(sessionStorage))).toEqual([]);
  });

  test("COMP201 keeps its own source and rejects an oversized upload",async({page})=>{
    await open(page,"COMP201");
    const editor=page.getByRole("textbox",{name:"Source code",exact:true});
    await expect(editor).toHaveValue("");
    await editor.fill("# separate enrollment");
    await stage(page,"Upload source");
    await page.getByRole("button",{name:"Save artifact response",exact:true}).click();
    await revision(page,2);
    await page.getByRole("button",{name:"Question 2",exact:true}).click();
    await page.getByLabel("Response file",{exact:true}).setInputFiles({name:"too-large.txt",mimeType:"text/plain",buffer:Buffer.alloc(131073,65)});
    await stage(page,"Upload file",413);
    await expect(page.locator("main").getByRole("alert")).toContainText("upload exceeds the allowed");
    await revision(page,2);
  });
});
