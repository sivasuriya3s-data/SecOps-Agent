import { expect, test, type Page } from "@playwright/test";
import { a11y } from "./helpers";

test.skip(!!process.env.PROD_URL, "demo stack only");

async function login(page: Page, user: string) {
  await page.goto("/login");
  await page.getByLabel("Username").fill(user);
  await page.getByLabel("Password").fill(user);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
}

async function incidents(page: Page) {
  await page.getByRole("link", { name: "Incidents", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Incidents", exact: true })).toBeVisible();
  await page.getByRole("button", { name: /^All/ }).click(); // the queue opens on open work only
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

test("overview shows live metrics and the work that needs a human", async ({ page }) => {
  await login(page, "analyst");
  await expect(page.getByText("Response actions")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Needs attention" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Approval queue" })).toBeVisible();
  await a11y(page);
});

test("analyst runs an incident end to end", async ({ page }) => {
  await login(page, "analyst");
  await incidents(page);
  await expect(page.getByRole("link", { name: /Shadow copy deletion/ })).toBeVisible();
  await a11y(page);

  await page.getByRole("link", { name: /Credential dumping on web-1/ }).click();
  await expect(page.getByRole("heading", { name: "Credential dumping on web-1" })).toBeVisible();
  await expect(page.getByText(/true positive/).first()).toBeVisible();
  await expect(page.getByText("hashes verified")).toBeVisible();      // evidence viewer, verified at close
  await expect(page.getByRole("group", { name: /Blast radius graph/ })).toBeVisible();
  await expect(page.getByRole("group", { name: /Agent trace/ })).toBeVisible();
  await expect(page.getByRole("cell", { name: "isolate_host" }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Create ticket" })).toHaveCount(0); // closed: nothing left to do
  await a11y(page);

  await incidents(page);
  await page.getByRole("link", { name: /Shadow copy deletion/ }).click();
  await page.getByRole("button", { name: "Create ticket" }).click();
  await expect(page.getByRole("status").filter({ hasText: /Created SEC-\d+/ })).toBeVisible();
});

test("analyst requests an action and policy decides", async ({ page }) => {
  await login(page, "analyst");
  await incidents(page);
  await page.getByRole("link", { name: /Domain discovery from vpn-gw/ }).click();
  await page.getByRole("button", { name: "Request action" }).click();
  const dlg = page.getByRole("dialog", { name: "Request a response action" });
  await dlg.getByLabel("Action").selectOption("block_domain");
  await dlg.getByLabel("Target").fill("c2.evil.example");
  await dlg.getByLabel("Reason").fill("seen in proxy logs");
  await a11y(page);
  await dlg.getByRole("button", { name: "Request action" }).click();
  await expect(page.getByText("Block domain is done.")).toBeVisible();
  await expect(page.getByRole("row", { name: /block_domain.*c2.evil.example/ })).toContainText("executed");
});

test("command palette jumps to an incident and shows its reasoning path", async ({ page }) => {
  await login(page, "analyst");
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox", { name: "Jump to a page or incident" }).fill("LSASS");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "LSASS memory dump on mail-1" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Triage stages" })).toBeVisible();
  await expect(page.getByText("Verdict decided here")).toBeVisible();
  await a11y(page);
});

test("incident filters narrow the queue", async ({ page }) => {
  await login(page, "analyst");
  await incidents(page);
  await page.getByLabel("Filter incidents").fill("hr-ws-04");
  await expect(page.getByRole("link", { name: /Ransomware precursor on hr-ws-04/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /Credential dumping on web-1/ })).toHaveCount(0);
});

test("tier-0 incident shows the denied automatic action", async ({ page }) => {
  await login(page, "analyst");
  await incidents(page);
  await page.getByRole("link", { name: /Encoded PowerShell on dc-1/ }).click();
  const row = page.getByRole("row", { name: /isolate_host.*dc-1/ });
  await expect(row).toContainText("denied");
});

test("analyst sees the approval but cannot approve; approver can", async ({ page }) => {
  await login(page, "analyst");
  await page.getByRole("link", { name: /^Approvals/ }).click();
  await expect(page.getByRole("heading", { name: /patch on app-1/ })).toBeVisible();
  await expect(page.getByText("Only an approver can approve this.").first()).toBeVisible();
  await expect(page.getByRole("button", { name: /^Approve/ })).toHaveCount(0);
  await a11y(page);

  await page.getByRole("button", { name: "Sign out" }).click();
  await login(page, "approver");
  await page.getByRole("link", { name: /^Approvals/ }).click();
  const card = page.getByRole("article").filter({ has: page.getByRole("heading", { name: /patch on app-1/ }) });
  await card.getByRole("button", { name: "Approve patch" }).click();
  await expect(page.getByText("Approved and executed.")).toBeVisible();
  await expect(page.getByRole("heading", { name: /patch on app-1/ })).toHaveCount(0);
});

test("approver rolls back an executed isolation from the incident page", async ({ page }) => {
  await login(page, "approver");
  await incidents(page);
  await page.getByRole("link", { name: /Credential dumping on web-1/ }).click();
  const row = page.getByRole("row", { name: /isolate_host.*web-1/ });
  await row.getByRole("button", { name: "Roll back" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Rolled back isolate_host." })).toBeVisible();
  await expect(row).toContainText("rolled back");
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

test("auditor sees an intact chain, exports a signed copy and sees honest integration status", async ({ page }) => {
  await login(page, "auditor");
  await page.getByRole("link", { name: "Audit trail" }).click();
  await expect(page.getByText("Intact")).toBeVisible();
  await page.getByRole("button", { name: "Export signed copy" }).click();
  await expect(page.getByText(/Hashes re-verified/)).toBeVisible();
  await a11y(page);
  await page.getByRole("link", { name: "Integrations" }).click();
  await expect(page.getByText("Policy engine")).toBeVisible();
  await expect(page.getByText("Stand-in").first()).toBeVisible();
  await a11y(page);
});

test("read-only user sees no write controls", async ({ page }) => {
  await login(page, "readonly");
  await expect(page.getByRole("link", { name: /^Approvals/ })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Query builder" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Audit trail" })).toHaveCount(0);
  await incidents(page);
  await page.getByRole("link", { name: /Credential dumping on web-1/ }).click();
  await expect(page.getByRole("button", { name: "Create ticket" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Roll back|Approve/ })).toHaveCount(0);
});

test("overview is usable on a phone-sized screen", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await login(page, "analyst");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(overflow).toBeLessThanOrEqual(0);
  await page.getByRole("button", { name: "Open navigation" }).click();
  await page.getByRole("dialog", { name: "Navigation" }).getByRole("link", { name: "Incidents", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Incidents", exact: true })).toBeVisible();
});
