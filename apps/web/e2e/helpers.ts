import AxeBuilder from "@axe-core/playwright";
import { createHmac } from "node:crypto";
import { expect, type Page } from "@playwright/test";

export async function a11y(page: Page) {
  const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]).analyze();
  const bad = r.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  expect(bad.map((v) => `${v.id}: ${v.nodes[0]?.html}`)).toEqual([]);
}

export async function noSidewaysScroll(page: Page) {
  const wide = await page.evaluate(() => {
    if (document.documentElement.scrollWidth <= window.innerWidth) return [];
    const clipped = (e: Element | null): boolean => !!e && e !== document.body && (/auto|scroll|hidden/.test(getComputedStyle(e).overflowX) || clipped(e.parentElement));
    const found = [...document.querySelectorAll("main *, header *")].filter((e) => e.getBoundingClientRect().right > window.innerWidth + 1 && !clipped(e.parentElement))
      .slice(0, 4).map((e) => `${location.pathname}: ${e.tagName} ${e.getAttribute("class")} "${e.textContent?.slice(0, 40)}"`);
    return found.length ? found : [`${location.pathname}: the page scrolls sideways`];
  });
  expect(wide).toEqual([]);
}

function totp(secret: string): string {
  const bits = [...secret.replace(/\s/g, "").toUpperCase()].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const t = Buffer.alloc(8);
  t.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const h = createHmac("sha1", key).update(t).digest();
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

export async function firstLogin(page: Page, login: string) {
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
