import { expect, test } from "@playwright/test";

const phase = process.env.WP08_BROWSER_STAGE;
const apiOrigin = process.env.WP08_BROWSER_API_ORIGIN || "http://127.0.0.1:8010";
const learner = "e60ee825-8242-5e4e-b7ac-6b283b0cda6b";

test("WP08 real deadline status and read-only saved work", async ({ page, baseURL }) => {
  test.skip(phase !== "pending" && phase !== "finalized", "Requires the disposable WP08 owner fixture.");
  await page.context().addCookies([{name:"session_id",value:learner,url:baseURL!,httpOnly:true,sameSite:"Lax"}]);
  await page.route("**/computorium-api/api/v1/**", async route => {
    const url = new URL(route.request().url());
    await route.fulfill({response:await route.fetch({url:apiOrigin+url.pathname+url.search})});
  });
  await page.goto("/computorium/releases");
  const card = page.getByRole("article").filter({hasText:"COMP101"}).filter({has:page.getByRole("heading",{name:"Response practice",exact:true})});
  await card.getByRole("button",{name:"View COMP101 release",exact:true}).click();
  await page.getByRole("link",{name:"Open assessment workspace",exact:true}).click();
  await page.getByRole("button",{name:phase === "pending" ? "Attempt 1 · expired" : "Attempt 1 · deadline finalized",exact:true}).click();
  const editor = page.locator(".attempt-panel");
  if (phase === "pending") {
    await expect(editor.getByText("Deadline finalization pending.",{exact:true})).toBeVisible();
    await expect(editor.getByText("Awaiting evaluation",{exact:true})).toHaveCount(0);
  } else {
    await expect(editor.getByText("Awaiting evaluation",{exact:true})).toBeVisible();
    await expect(editor.getByText(/Finalized after the deadline/)).toBeVisible();
    await expect(editor.getByText(/^Submitted /)).toHaveCount(0);
  }
  await expect(editor.getByRole("button",{name:/Save response|Submit attempt/})).toHaveCount(0);
  await expect(editor.getByRole("button",{name:"Reload saved work"})).toBeVisible();
});
