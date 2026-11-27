import { expect, Page, test } from "@playwright/test";

const A = "11111111-1111-4111-8111-111111111111";
const offerings = [
  { id: A, course: { id: "c101", code: "COMP101", title: "Introduction to Programming" }, academic_year: 2026, term: "fall", status: "active", timezone: "Africa/Casablanca", sections: [{ id: "section-a", code: "A", title: "Section A", status: "active" }], visible_section_count: 1, access: { enrolled: true, teaching: false, course_administration: false } },
  { id: "22222222-2222-4222-8222-222222222222", course: { id: "c201", code: "COMP201", title: "Algorithms and Data Structures" }, academic_year: 2026, term: "fall", status: "active", timezone: "Africa/Casablanca", sections: [{ id: "section-n", code: "N", title: "Section N", status: "active" }], visible_section_count: 1, access: { enrolled: true, teaching: false, course_administration: false } },
];

async function apiFixture(page: Page, { status = 200, role = "participant", empty = false }: { status?: number; role?: string; empty?: boolean } = {}) {
  await page.route("**/computorium-api/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith("context/")) {
      await route.fulfill({ status, json: status === 200 ? { principal: { id: 1001, name: "Synthetic Learner" }, membership: { role }, service: "computorium", csrf_token: "test-csrf" } : { error: { code: "test", message: "Synthetic test state" }, correlation_id: "test-correlation" } });
      return;
    }
    const data = empty ? [] : offerings.map((row) => role === "educator" && row.id === A ? { ...row, access: { ...row.access, enrolled: false, teaching: true } } : row);
    await route.fulfill({ status: 200, json: url.pathname.endsWith("offerings/") ? { count: data.length, next: null, previous: null, results: data } : data.find((row) => url.pathname.includes(row.id)) });
  });
}

test("learner sees independent offerings and refreshes a namespaced detail", async ({ page }) => {
  await apiFixture(page);
  await page.goto("/computorium");
  await expect(page.getByRole("heading", { name: "Introduction to Programming" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Algorithms and Data Structures" })).toBeVisible();
  const card = page.locator("article").filter({ hasText: "COMP101" });
  await expect(card.locator("dd").first()).toHaveText("A");
  await card.getByRole("link", { name: "View offering" }).click();
  await expect(page).toHaveURL(`/computorium/offerings/${A}`);
  await page.reload();
  await expect(page.getByRole("heading", { name: "Offering details" })).toBeVisible();
  await expect(page.locator("article")).toHaveCount(1);
});

test("educator has assigned teaching and own learning states", async ({ page }) => {
  await apiFixture(page, { role: "educator" });
  await page.goto("/computorium");
  await expect(page.locator("article").filter({ hasText: "COMP101" })).toContainText("Teaching");
  await expect(page.locator("article").filter({ hasText: "COMP201" })).toContainText("Learning");
  await expect(page.locator("article").filter({ hasText: "COMP101" })).not.toContainText("Section B");
});

test("valid member without courses receives a useful empty state", async ({ page }) => {
  await apiFixture(page, { empty: true, role: "educator" });
  await page.goto("/computorium");
  await expect(page.getByRole("heading", { name: "No courses assigned yet" })).toBeVisible();
  await expect(page.locator("article")).toHaveCount(0);
});

test("no service membership is distinct from an unavailable identity service", async ({ page }) => {
  await apiFixture(page, { status: 403 });
  await page.goto("/computorium");
  await expect(page.getByRole("heading", { name: "Service access is required" })).toBeVisible();
  await page.unroute("**/computorium-api/api/v1/**");
  await apiFixture(page, { status: 503 });
  await page.reload();
  await expect(page.getByRole("heading", { name: "Temporarily unavailable" })).toBeVisible();
  await expect(page.locator("article")).toHaveCount(0);
});

test("unauthenticated page navigates to central login without a next promise", async ({ page }) => {
  await apiFixture(page, { status: 401 });
  await page.route("**/login", (route) => route.fulfill({ contentType: "text/html", body: "<h1>Synthetic central login destination</h1>" }));
  await page.goto("/computorium");
  await expect(page).toHaveURL("/login");
  await expect(page.getByRole("heading", { name: "Synthetic central login destination" })).toBeVisible();
});

test("production scripts and styles stay under the configured namespace", async ({ page, request }) => {
  await apiFixture(page);
  await page.goto("/computorium");
  await expect(page.locator("article")).toHaveCount(2);
  const urls = await page.locator("script[src],link[rel=stylesheet]").evaluateAll((elements) => elements.map((element) => element.getAttribute("src") || element.getAttribute("href")));
  expect(urls.length).toBeGreaterThan(1);
  for (const url of urls) {
    expect(url).toMatch(/^\/computorium\/_next\//);
    expect((await request.get(url!)).status()).toBe(200);
  }
  expect((await request.get("/offerings/" )).status()).toBe(404);
  expect((await request.get("/computorium-api/internal/holon/roles/?service=computorium")).status()).toBe(404);
});

test("shared theme honors saved preference, synchronizes tabs and follows system", async ({ context, page }) => {
  await apiFixture(page);
  await page.emulateMedia({ colorScheme: "light" });
  await page.addInitScript(() => { localStorage.setItem("holon-theme", "dark"); localStorage.setItem("theme", "light"); });
  await page.goto("/computorium");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.getByLabel("Appearance")).toHaveValue("dark");
  const second = await context.newPage();
  await apiFixture(second);
  await second.goto("/computorium");
  await expect(second.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByLabel("Appearance").selectOption("light");
  await expect(second.locator("html")).toHaveAttribute("data-theme", "light");
  await page.getByLabel("Appearance").selectOption("system");
  await page.emulateMedia({ colorScheme: "dark" });
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect(await page.evaluate(() => localStorage.getItem("holon-theme"))).toBe("system");
});

test("theme renders with unavailable storage and controls still work", async ({ page }) => {
  await apiFixture(page);
  await page.emulateMedia({ colorScheme: "dark" });
  await page.addInitScript(() => {
    Storage.prototype.getItem = () => { throw new DOMException("Storage disabled"); };
    Storage.prototype.setItem = () => { throw new DOMException("Storage disabled"); };
  });
  await page.goto("/computorium");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByLabel("Appearance").selectOption("light");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.getByRole("heading", { name: "Courses & offerings" })).toBeVisible();
});

test("no saved theme follows OS instead of a conflicting legacy key", async ({ page }) => {
  await apiFixture(page);
  await page.emulateMedia({ colorScheme: "dark" });
  await page.addInitScript(() => { localStorage.removeItem("holon-theme"); localStorage.setItem("theme", "light"); });
  await page.goto("/computorium");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.getByLabel("Appearance")).toHaveValue("system");
});
