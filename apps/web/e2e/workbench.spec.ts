import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

async function login(page: Page, user: string) {
  await page.goto("/login");
  await page.getByLabel("Username").fill(user);
  await page.getByLabel("Password").fill(user);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Incidents" })).toBeVisible();
}

async function a11y(page: Page) {
  const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]).analyze();
  const bad = r.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  expect(bad.map((v) => `${v.id}: ${v.nodes[0]?.html}`)).toEqual([]);
}

test("bad password shows an error and stays on login", async ({ page }) => {
  await page.goto("/login");
  await page.getByLabel("Username").fill("analyst");
  await page.getByLabel("Password").fill("wrong");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Sign-in failed" })).toBeVisible();
});

test("unauthenticated visit redirects to login", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
});

test("analyst runs an incident end to end", async ({ page }) => {
  await login(page, "analyst");
  await expect(page.getByRole("link", { name: /Shadow copy deletion/ })).toBeVisible();
  await expect(page.getByText("Auto / approved actions")).toBeVisible();
  await a11y(page);

  await page.getByRole("link", { name: /Credential dumping on web-1/ }).click();
  await expect(page.getByRole("heading", { name: "Credential dumping on web-1" })).toBeVisible();
  await expect(page.getByText(/true positive/)).toBeVisible();
  await expect(page.getByText("hashes verified")).toBeVisible();      // evidence viewer, verified at close
  await expect(page.getByRole("group", { name: /Blast radius graph/ })).toBeVisible();
  await expect(page.getByRole("group", { name: /Agent trace/ })).toBeVisible();
  await expect(page.getByRole("cell", { name: "isolate_host" })).toBeVisible();
  await page.getByRole("button", { name: "Create ticket" }).click();
  await expect(page.getByRole("status").filter({ hasText: /Created SEC-\d+/ })).toBeVisible();
  await a11y(page);
});

test("tier-0 incident shows the denied automatic action", async ({ page }) => {
  await login(page, "analyst");
  await page.getByRole("link", { name: /Encoded PowerShell on dc-1/ }).click();
  const row = page.getByRole("row", { name: /isolate_host.*dc-1/ });
  await expect(row).toContainText("denied");
});

test("analyst sees the approval but cannot approve; approver can", async ({ page }) => {
  await login(page, "analyst");
  await page.getByRole("link", { name: "Approvals" }).click();
  await expect(page.getByRole("heading", { name: /patch on app-1/ })).toBeVisible();
  await expect(page.getByText("Only an approver can approve this.")).toBeVisible();
  await expect(page.getByRole("button", { name: /^Approve/ })).toHaveCount(0);
  await a11y(page);

  await page.getByRole("button", { name: "Sign out" }).click();
  await login(page, "approver");
  await page.getByRole("link", { name: "Approvals" }).click();
  await page.getByRole("button", { name: "Approve patch" }).click();
  await expect(page.getByText("Approved and executed.")).toBeVisible();
  await expect(page.getByText("Nothing to approve")).toBeVisible();
});

test("query builder shows the query for review before it can run", async ({ page }) => {
  await login(page, "analyst");
  await page.getByRole("link", { name: "Query builder" }).click();
  await page.getByLabel("Describe what you want to find").fill("show activity on host web-1");
  await page.getByRole("button", { name: "Translate to a query" }).click();
  await expect(page.getByTestId("query")).toHaveText('host:"web-1"');
  const run = page.getByRole("button", { name: "Run query" });
  await expect(run).toBeDisabled();
  await page.getByLabel(/I reviewed this query/).check();
  await run.click();
  await expect(page.getByRole("table", { name: "Query results" })).toBeVisible();
  await a11y(page);
});

test("read-only user sees no write controls", async ({ page }) => {
  await login(page, "readonly");
  await expect(page.getByRole("link", { name: "Approvals" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Query builder" })).toHaveCount(0);
  await page.getByRole("link", { name: /Credential dumping on web-1/ }).click();
  await expect(page.getByRole("button", { name: "Create ticket" })).toHaveCount(0);
});

test("queue is usable on a phone-sized screen", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await login(page, "analyst");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});
