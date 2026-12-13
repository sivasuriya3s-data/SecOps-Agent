# Task Plan: Autonomous SecOps Platform

## Goal
Build the multi-tenant, governed-agent SecOps platform in 8 phases; stop and report after each, start the next only on "go".

## Next Step
User reviews docs/ARCHITECTURE.md, DECISIONS.md, ROADMAP.md, answers open questions in findings.md, then says "go" for Phase 1.

## Current Phase
Phase 0 (planning)

## Phases

### Phase 0: Planning
- [x] Check skills available
- [x] Write ARCHITECTURE, DECISIONS, ROADMAP
- [x] Open questions + Phase 1 layout and definition of done (findings.md)
- **Status:** complete

### Phase 1: Foundation and platform skeleton
- [ ] Monorepo, CI, Compose, Terraform/Helm skeletons
- [ ] Keycloak auth + roles, tenant model, RLS, secrets, OTel, logging, health, versioning, error model
- **Status:** pending

### Phase 2: Ingestion and data layer
- **Status:** pending

### Phase 3: Control plane (cases, policy, detections)
- **Status:** pending

### Phase 4: Agent runtime and first agents
- **Status:** pending

### Phase 5: Forensics, evidence vault and response
- **Status:** pending

### Phase 6: Workbench
- **Status:** pending

### Phase 7: Hunting, threat intel, learning loop
- **Status:** pending

### Phase 8: Enterprise hardening and release
- **Status:** pending

## Decisions Made
| Decision | Rationale |
|----------|-----------|
| Docs written before any code | Brief says plan, ask, then stop for "go" |
| Fallbacks for missing skills (see findings.md) | Per brief |

## Errors Encountered
| Error | Resolution |
|-------|------------|
