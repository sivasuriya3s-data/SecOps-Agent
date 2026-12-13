---
title: Workbench design system
reference: linear.app (awesome-design-md), adapted for a dense operations tool
status: v1
---

# Design

**Intent.** A calm, dense, dark console for people who triage all day. Information first, ornament never.
Derived from the Linear reference: near-black canvas, one lavender accent, hairline borders, tight type.

## Tokens (see `app/globals.css`)
| Token | Value | Use |
|---|---|---|
| canvas | `#0b0c0e` | page background |
| surface / surface-2 | `#131518` / `#1a1d21` | cards, nav, hover |
| hairline | `#2a2e35` | all borders (no shadows) |
| ink / muted | `#f2f3f5` / `#a7adb8` | text (muted is 8:1 on surface) |
| brand / brand-hover | `#4f5bc4` / `#5a66d6` | primary button fill (white text, 5.8:1) |
| link | `#a5adff` | text links on dark surfaces |
| danger / warn / ok | `#ff7b72` / `#f5b94a` / `#4cc38a` | severity and state, always paired with a text label |

## Rules
- Type: Inter (system fallback), 14px body, 24px page titles, mono for hosts, hashes and queries.
- Colour never carries meaning alone: severity and status are always words.
- One primary button per view. Destructive or gated actions name the action ("Approve patch").
- Every list has an empty, loading and error state. Errors use `role="alert"`; progress uses `role="status"`.
- Motion: 300 ms entrance on metric tiles only, through `gsap.matchMedia` so `prefers-reduced-motion` disables it.
- Accessibility target: WCAG 2.2 AA. Skip link, visible focus ring, table captions and `scope`, labelled form fields,
  graphs have text alternatives. Checked with axe in the Playwright suite.
- Role-based UI: navigation and buttons a role cannot use are not rendered; the API enforces the same rules.
