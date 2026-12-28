import AxeBuilder from "@axe-core/playwright";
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
