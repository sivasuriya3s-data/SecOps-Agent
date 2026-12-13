---
title: Decisions (ADRs)
status: draft
tags: [secops, adr]
---

# Decisions

Format: context, decision, consequence. Locked by the brief unless marked *proposed*.

## ADR-001 Backend: Python 3.12, FastAPI, Pydantic v2, SQLAlchemy, Alembic
Locked. One language across API, agents and workers.

## ADR-002 Agents on LangGraph, all model calls via LiteLLM
Locked. The gateway is the single place for budgets, routing, logging and model swaps (Claude now, sovereign later). No direct provider SDK calls elsewhere; enforced by a lint rule in Phase 4.

## ADR-003 Postgres with RLS is the system of record
Locked. Tenant context is set per transaction (`SET LOCAL app.tenant_id`); policies use `current_setting`. The app role is not a superuser and has no BYPASSRLS. pgvector for RAG, Redis for cache, Neo4j only for the context graph.

## ADR-004 NATS JetStream for messaging
Locked. Subject convention `t.<tenant_id>.<domain>.<event>`; DLQ stream and replay from Phase 2.

## ADR-005 Temporal executes, agents reason
Locked. Agents only propose actions; Temporal workflows execute them deterministically, with compensating (rollback) steps.

## ADR-006 OPA for policy, Rego in Git, unit-tested
Locked. Tests written before policies. Default decision is deny.

## ADR-007 Evidence in S3 Object Lock with SHA-256 manifests
Locked. MinIO in dev. Per-tenant prefix and bucket policy.

## ADR-008 Keycloak single realm, tenant via claim *(proposed)*
Realm-per-tenant does not scale and complicates SSO federation. One realm, `tenant_id` claim from groups, roles per tenant. Revisit if a customer demands a dedicated realm.

## ADR-009 Services added to Compose in the phase that needs them *(proposed)*
Phase 1 Compose: Keycloak, Postgres, Redis, OpenBao, OTel collector, Grafana. Neo4j (P2), NATS (P2), Temporal and MinIO (P5), Langfuse (P4), OpenCTI (P7). Keeps the dev box usable.

## ADR-010 Tooling *(proposed)*
`uv`, `ruff`, `mypy --strict`, `pytest`; `pnpm`, ESLint, `tsc`; Trivy, gitleaks; GitHub Actions. Docs are Obsidian-flavoured Markdown.

## ADR-011 Audit log tamper evidence *(proposed)*
Append-only table (insert-only grants, no UPDATE/DELETE), each row stores the hash of the previous row per tenant. Periodic anchor of the head hash into the evidence vault (Phase 5).

## ADR-012 Contracts and mocks first
Every connector implements one interface and ships a fake; contract tests run against both fake and real.
