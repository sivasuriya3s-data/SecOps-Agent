---
title: Architecture
status: draft
tags: [secops, architecture]
---

# Architecture

> [!summary] Principle
> Humans govern, machines execute. Nothing automated runs without context, policy validation and an audit record.

## Layers

```
Ingestion (MCP connectors: SIEM, EDR, CMDB, intel)
   -> Data (OCSF normaliser, case store, context graph)
      -> Agents (Triage, Investigate, Correlate, Enrich, Threat Intel, Containment, Hunt, Narrator)
         -> Workbench (Single Pane of Glass UI)

Trust & Control plane across all layers:
RBAC | guardrails | approvals | rollback | audit log | OPA | evidence vault
Learning loop: analyst feedback -> proposed rules -> human approval -> ingestion
```

## Components

| Layer | Component | Tech | Phase |
|---|---|---|---|
| Ingestion | MCP connector interface + fakes | Python, MCP | 2 |
| Ingestion | Event bus with DLQ and replay | NATS JetStream | 2 |
| Data | OCSF normaliser, schema registry, LLM-assisted parser generation (human-approved) | Python | 2 |
| Data | System of record, RLS per tenant | PostgreSQL | 1 |
| Data | RAG (Sigma, ATT&CK, SOPs) | pgvector | 4 |
| Data | Context graph (assets, identities, tier, dependencies) | Neo4j | 2 |
| Control | Cases, SLA, timeline; Sigma lifecycle; confidence scoring | FastAPI | 3 |
| Control | Policy engine and approval gate | OPA (Rego, in Git) | 3 |
| Agents | Graph-based agents, sandboxed per incident | LangGraph | 4 |
| Agents | Single model gateway, budgets, tracing | LiteLLM, Langfuse | 4 |
| Execution | Deterministic workflows with rollback | Temporal | 5 |
| Evidence | Write-once store, SHA-256 manifests, chain of custody | S3 Object Lock (MinIO dev) | 5 |
| Forensics | Collection profiles Light/Standard/Deep | Velociraptor | 5 |
| Identity | SSO, roles | Keycloak; secrets in OpenBao | 1 |
| UI | Workbench | Next.js, Tailwind, Recharts, React Flow | 6 |
| Intel | Threat intel | OpenCTI | 7 |
| Ops | Traces, metrics, logs | OpenTelemetry, Grafana | 1 |

## Cross-cutting invariants

1. **Tenant everywhere.** `tenant_id` on every table, NATS subject (`t.<tenant>.…`), object path (`<tenant>/…`), cache key (`<tenant>:…`) and trace attribute. Postgres RLS enforces it; the app DB role has no BYPASSRLS.
2. **Safe by default.** Containment needs OPA approval. Tier-0 assets are never touched automatically. Every action has a rollback.
3. **Immutable audit.** Agent decisions, policy decisions and approvals go to an append-only log (insert-only role, hash-chained rows) and an OTel trace.
4. **Grounded verdicts.** Retrieval only from approved corpora; every verdict links to evidence; outputs are schema-validated.
5. **Cost valve.** Rules, then small model, then large model only for likely-real alerts. LLM cost recorded per incident.
6. **Vendor-agnostic.** OCSF above the connector layer; connectors share one interface and ship a mock.

## Reactive flow (target, Phase 5)

alert -> connector -> OCSF -> triage (cheap tier) -> case + confidence score -> investigate/enrich/correlate -> evidence collection -> proposed action -> OPA decision (allow / deny / needs approval) -> Temporal workflow executes -> rollback available -> audit throughout -> close.

Diagrams are produced with `diagram-design` into `docs/diagrams/` as each phase lands.
