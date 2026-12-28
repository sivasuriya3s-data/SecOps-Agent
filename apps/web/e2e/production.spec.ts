/** A new customer's first hour against a freshly installed production stack (deploy/production).
 *  Needs PROD_URL and ADMIN_LOGIN, the "user:temporary-password" that install.sh printed. */
import { createHmac } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { a11y, noSidewaysScroll } from "./helpers";

const URL_ = process.env.PROD_URL ?? "";
test.skip(!URL_, "PROD_URL is not set");
test.describe.configure({ mode: "serial" });
test.use({ baseURL: URL_, ignoreHTTPSErrors: true });

function totp(secret: string): string {
  const bits = [...secret.replace(/\s/g, "").toUpperCase()].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const t = Buffer.alloc(8);
  t.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const h = createHmac("sha1", key).update(t).digest();
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

async function firstLogin(page: Page, login: string) {
  const [user, temp] = login.split(":");
  await page.goto("/");
  await page.getByRole("button", { name: "Continue to sign in" }).click();
  await page.locator("#username").fill(user);
  await page.locator("#password").fill(temp);
  await page.locator("#kc-login").click();
  const pw = page.locator("#password-new");
  const manual = page.locator("#mode-manual");
  const home = page.getByRole("heading", { name: "Security overview" });
  for (let i = 0; i < 3; i++) { // new password and authenticator, in whichever order they are asked
    await expect(pw.or(manual).or(home).first()).toBeVisible();
    if (await home.isVisible()) return;
    if (await pw.isVisible()) {
      await pw.fill(`Correct-horse-${user}-9`);
      await page.locator("#password-confirm").fill(`Correct-horse-${user}-9`);
      await page.locator("input[type=submit], button[type=submit]").first().click();
    } else {
      await manual.click();
      const secret = await page.locator("#kc-totp-secret-key").innerText();
      await page.locator("#totp").fill(totp(secret));
      await page.locator("#userLabel").fill("test");
      await page.locator("#saveTOTPBtn").click();
    }
  }
  await expect(home).toBeVisible();
}

let admin: Page;
let approver: Page;
let key = "";
let approverLogin = "";
const HOST = "web-1";
const RUN = Date.now().toString(36); // names are unique on a server, so each run brings its own

test.beforeAll(async ({ browser }) => {
  const ctx = { baseURL: URL_, ignoreHTTPSErrors: true, colorScheme: "dark" as const }; // light is checked on its own below
  admin = await (await browser.newContext(ctx)).newPage();
  approver = await (await browser.newContext(ctx)).newPage();
});

test("the server refuses what it should", async ({ request }) => {
  expect((await request.get("/healthz")).ok()).toBe(true);
  expect((await request.get("/api/v1/cases")).status()).toBe(401);
  for (const p of ["/auth/admin/master/console/", "/auth/realms/master/.well-known/openid-configuration"]) {
    expect((await request.get(p)).status(), p).toBe(404);
  }
  const direct = await request.post("/auth/realms/secops/protocol/openid-connect/token", {
    form: { client_id: "secops-web", grant_type: "password", username: "x", password: "y" },
  });
  expect((await direct.json()).error).toBe("unauthorized_client"); // passwords only on the sign-in page
  const h = (await request.get("/login")).headers();
  expect(h["content-security-policy"]).toContain("frame-ancestors 'none'");
  expect(h["strict-transport-security"]).toBeTruthy();
  expect(h["x-powered-by"]).toBeUndefined();
});

test("first sign-in needs a new password and an authenticator", async () => {
  await firstLogin(admin, process.env.ADMIN_LOGIN!);
  await expect(admin.getByText("synthetic data")).toHaveCount(0);
  await expect(admin.getByText("All clear")).toBeVisible();
  await a11y(admin);
});

test("admin imports assets and gets a useful error for a bad file", async () => {
  await admin.getByRole("link", { name: "Settings" }).click();
  await expect(admin.getByRole("heading", { name: "6 of 6 steps left" })).toBeVisible();
  await a11y(admin);
  await admin.getByRole("button", { name: "Assets", exact: true }).click();
  const file = admin.getByLabel("CSV file");
  await file.setInputFiles({ name: "bad.csv", mimeType: "text/csv", buffer: Buffer.from("name,tier\nweb-1,9\n") });
  await expect(admin.getByRole("alert").filter({ hasText: "Line 2" })).toBeVisible();
  await file.setInputFiles({ name: "ok.csv", mimeType: "text/csv", buffer: Buffer.from(`name,kind,tier,depends_on\n${HOST},host,2,db-1\ndb-1,host,1,\ndc-1,host,0,\n`) });
  await expect(admin.getByText("3 assets imported.")).toBeVisible();
  await a11y(admin);
});

test("a connector cannot be pointed at the server's own network", async () => {
  await admin.getByRole("button", { name: "Connectors", exact: true }).click();
  await admin.getByRole("button", { name: "Connect Response actions" }).click();
  await admin.getByLabel("URL", { exact: true }).fill("http://postgres:5432/");
  await admin.getByLabel(/Signing key/).fill("k");
  await admin.getByRole("button", { name: "Save and test" }).click();
  await expect(admin.getByRole("alert").filter({ hasText: "internal to this server" })).toBeVisible();
  await a11y(admin);
});

test("an ingest key sends an alert once, however often it is retried", async ({ request }) => {
  await admin.getByRole("button", { name: "API keys", exact: true }).click();
  await admin.getByLabel("Name", { exact: true }).fill("e2e");
  await admin.getByRole("button", { name: "Create key" }).click();
  key = await admin.getByRole("status").locator("code").innerText();
  await a11y(admin);
  const send = () => request.post("/api/v1/alerts", {
    headers: { Authorization: `ApiKey ${key}` },
    data: { alerts: [{ title: "Credential dumping", severity: "critical", host: HOST, external_id: "e2e-1", events: ["mimikatz.exe sekurlsa::logonpasswords"] }] },
  });
  for (let i = 0; i < 3; i++) expect((await send()).status()).toBe(202);
  expect((await request.get("/api/v1/cases", { headers: { Authorization: `ApiKey ${key}` } })).status()).toBe(403);
  await admin.getByRole("link", { name: "Incidents", exact: true }).click();
  await expect(admin.getByRole("link", { name: "Credential dumping" })).toHaveCount(1, { timeout: 30_000 });
});

test("analyst works the case; nothing runs before a person approves", async () => {
  await admin.getByRole("link", { name: "Credential dumping" }).click();
  await expect(admin.getByText("No language model is connected")).toBeVisible();
  const row = admin.getByRole("row", { name: /isolate_host/ });
  await expect(row).toContainText("pending approval");
  await admin.getByRole("button", { name: "Assign to me" }).click();
  await expect(admin.getByText(/^Assigned to/)).toBeVisible();
  await admin.getByLabel("Note", { exact: true }).fill("User confirms this was not them.");
  await admin.getByRole("button", { name: "Add note" }).click();
  await expect(admin.getByText("User confirms this was not them.").last()).toBeVisible();
  await admin.getByRole("button", { name: "Close incident" }).click();
  await admin.getByLabel("What happened").fill("too early");
  await admin.getByRole("dialog").getByRole("button", { name: "Close incident" }).click();
  await expect(admin.getByRole("alert").filter({ hasText: "waiting actions" })).toBeVisible();
  await a11y(admin);
  await admin.getByRole("button", { name: "Close", exact: true }).click();
});

test("admin invites an approver from the Team page", async () => {
  await admin.getByRole("link", { name: "Team" }).click();
  await expect(admin.getByText("Nobody can approve response actions yet.")).toBeVisible();
  await admin.getByRole("button", { name: "Add person" }).click();
  const dlg = admin.getByRole("dialog", { name: "Add a person" });
  await dlg.getByLabel("First name").fill("Ravi");
  await dlg.getByLabel("Last name").fill("Kumar");
  await dlg.getByLabel("User name").fill(`ravi-${RUN}`);
  await dlg.getByLabel("Email").fill(`ravi-${RUN}@example.test`);
  await dlg.getByLabel("Approver").check();
  await a11y(admin);
  await dlg.getByRole("button", { name: "Add person" }).click();
  approverLogin = `ravi-${RUN}:${await admin.getByTestId("temp-password").innerText()}`;
  await expect(admin.getByRole("row", { name: /Ravi Kumar/ })).toContainText("Invited");
  await expect(admin.getByRole("row", { name: /\(you\)/ }).getByRole("button")).toHaveCount(0); // no locking yourself out
  await a11y(admin);
});

test("approver decides; with no EDR the failure is stated, not hidden", async () => {
  await firstLogin(approver, approverLogin);
  await expect(approver.getByRole("link", { name: "Settings" })).toHaveCount(0);
  await approver.getByRole("link", { name: /^Approvals/ }).click();
  await approver.getByRole("button", { name: "Approve isolate host" }).click();
  await expect(approver.getByText("Approved, but it did not run: no EDR is connected")).toBeVisible();
  await a11y(approver);
});

test("admin closes the case and the audit trail is intact", async () => {
  await admin.getByRole("link", { name: "Incidents", exact: true }).click();
  await admin.getByRole("link", { name: "Credential dumping" }).click();
  await expect(admin.getByRole("row", { name: /isolate_host/ })).toContainText("no EDR is connected");
  await admin.getByRole("button", { name: "Close incident" }).click();
  await admin.getByLabel("What happened").fill("Host reimaged by hand.");
  await admin.getByRole("dialog").getByRole("button", { name: "Close incident" }).click();
  await expect(admin.getByText("Incident closed.")).toBeVisible();
  await expect(admin.getByRole("button", { name: "Request action" })).toHaveCount(0);
  await admin.getByRole("link", { name: "Audit trail" }).click();
  await expect(admin.getByText("Intact")).toBeVisible();
  await expect(admin.getByText("apikey.issued")).toBeVisible();
  await admin.getByRole("button", { name: "Export signed copy" }).click();
  await expect(admin.getByText(/Hashes re-verified/)).toBeVisible();
});

test("reports show the period and download as CSV", async () => {
  await admin.getByRole("link", { name: "Reports" }).click();
  await expect(admin.getByRole("img", { name: /Last 30 days: 1 alerts became 1 incidents/ })).toBeVisible();
  const file = admin.waitForEvent("download");
  await admin.getByRole("button", { name: "CSV" }).click();
  expect((await file).suggestedFilename()).toBe("incidents-30d.csv");
  await a11y(admin);
});

test("operator sees a healthy platform, backs up, and adds then suspends a customer", async () => {
  await admin.getByRole("link", { name: "Platform" }).click();
  await expect(admin.getByText("All working")).toBeVisible();
  await admin.getByRole("button", { name: "Back up now" }).click();
  await expect(admin.getByRole("button", { name: "Back up now" })).toBeEnabled({ timeout: 40_000 });
  await expect(admin.getByText(/Last backup \d+s ago/)).toBeVisible();
  await admin.getByRole("button", { name: "Verify every audit trail" }).click();
  await expect(admin.getByText(/audit entries are intact/)).toBeVisible();
  await a11y(admin);

  await admin.getByRole("button", { name: "Add customer" }).click();
  const dlg = admin.getByRole("dialog", { name: "Add a customer" });
  await dlg.getByLabel("Organisation").fill(`Globex ${RUN}`);
  await dlg.getByLabel("First name").fill("Hank");
  await dlg.getByLabel("Last name").fill("S");
  await dlg.getByLabel("User name").fill(`hank-${RUN}`);
  await dlg.getByLabel("Email").fill(`hank-${RUN}@globex.test`);
  await dlg.getByRole("button", { name: "Add customer" }).click();
  const temp = await admin.getByTestId("temp-password").innerText();

  const hank = await (await admin.context().browser()!.newContext({ baseURL: URL_, ignoreHTTPSErrors: true })).newPage();
  await firstLogin(hank, `hank-${RUN}:${temp}`);
  await expect(hank.getByText("All clear")).toBeVisible(); // a new customer sees none of the first one's data
  await expect(hank.getByRole("link", { name: "Platform" })).toHaveCount(0);
  await hank.getByRole("link", { name: "Team" }).click();
  await expect(hank.getByRole("row")).toHaveCount(2); // the header and Hank

  await admin.getByRole("button", { name: `Suspend Globex ${RUN}` }).click();
  await admin.getByRole("dialog").getByRole("button", { name: "Suspend customer" }).click();
  await expect(admin.getByRole("row", { name: new RegExp(`Globex ${RUN}`) })).toContainText("suspended");
  await hank.reload();
  await expect(hank.getByRole("alert").filter({ hasText: "suspended" })).toBeVisible({ timeout: 20_000 });
});

test("the light theme is as readable as the dark one, on every page", async () => {
  await admin.goto("/");
  await admin.getByRole("button", { name: "Switch to light theme" }).click();
  for (const path of ["/", "/incidents", "/reports", "/audit", "/integrations", "/team", "/settings#connectors", "/platform"]) {
    await admin.goto(path);
    await expect(admin.locator("h1")).toBeVisible();
    await expect(admin.locator("html")).toHaveAttribute("data-theme", "light");
    await admin.waitForLoadState("networkidle");
    await a11y(admin);
  }
  await admin.goto("/incidents");
  await admin.getByRole("button", { name: /^All/ }).click();
  await admin.getByRole("link", { name: "Credential dumping" }).click();
  await expect(admin.getByRole("heading", { name: "Agent trace" })).toBeVisible();
  await a11y(admin);
});

test("settings work on a phone and a revoked key stops at once", async ({ request }) => {
  await admin.setViewportSize({ width: 390, height: 800 });
  for (const path of ["/", "/reports", "/team", "/platform"]) {
    await admin.goto(path);
    await expect(admin.locator("h1")).toBeVisible();
    await noSidewaysScroll(admin);
  }
  for (const tab of ["start", "connectors", "assets", "policy", "keys"]) {
    await admin.goto(`/settings#${tab}`);
    await admin.reload();
    await expect(admin.getByRole("heading", { name: "Settings" })).toBeVisible();
    await noSidewaysScroll(admin);
    await a11y(admin);
  }
  admin.on("dialog", (d) => d.accept());
  await admin.getByRole("button", { name: "Revoke e2e" }).click();
  await expect(admin.getByText("Key revoked.")).toBeVisible();
  const r = await request.post("/api/v1/alerts", { headers: { Authorization: `ApiKey ${key}` }, data: { alerts: [{ title: "x", severity: 1 }] } });
  expect(r.status()).toBe(401);
  await admin.setViewportSize({ width: 1280, height: 800 });
});

test("signing out ends the session at the identity provider too", async () => {
  await admin.getByRole("button", { name: "Sign out" }).click();
  await expect(admin.getByRole("button", { name: "Continue to sign in" })).toBeVisible();
  await admin.getByRole("button", { name: "Continue to sign in" }).click();
  await expect(admin.locator("#username")).toBeVisible(); // asked again, not waved through
});
