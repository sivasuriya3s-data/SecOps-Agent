---
title: Roadmap
status: draft
tags: [secops, roadmap]
---

# Roadmap

Rule: one phase at a time. Each phase ends with full tests and linters, exit checks, docs, commit, then a stop-and-report. The next phase starts only on "go".

| # | Phase | Exit check |
|---|---|---|
| 1 | Foundation and platform skeleton | `docker compose up` runs the stack; login works; tenant-isolation test passes; CI green |
| 2 | Ingestion and data layer | Synthetic logs flow SIEM -> OCSF -> store; format change caught and parser proposed; graph answers blast radius of host X |
| 3 | Control plane (cases, policy, detections) | Alert becomes scored incident; action allowed/denied/approval by policy; all steps audited; Rego tests pass |
| 4 | Agent runtime and first agents | Eval dataset meets agreed precision/recall; cost per incident reported; prompt-injection cases do not change behaviour |
| 5 | Forensics, evidence vault, response | End-to-end reactive incident on mock data with rollback shown and evidence hash verified |
| 6 | Workbench | Analyst runs an incident end to end in the UI; Playwright E2E and accessibility checks pass |
| 7 | Hunting, threat intel, learning loop | New intel triggers a hunt that finds a planted indicator and opens an incident; rule goes candidate -> approved with audit trail |
| 8 | Enterprise hardening and release | Load targets met; restore drill succeeds; no open critical/high findings; release checklist signed |

## Dependencies
1 -> 2 -> 3 -> 4 -> 5 -> 6. Phase 7 needs 4 and 5. Phase 8 needs all.

## Risks
- Stack weight on a Windows dev box (mitigated by ADR-009).
- LLM-dependent exit checks (Phase 4) need agreed thresholds and a labelled dataset; synthetic data may flatter results.
- Phase 8 targets (load, RBI mapping) are undefined until we agree numbers.
