# SLOs and alerts (targets to adopt, not measured here)

| SLI | SLO | Alert |
|---|---|---|
| API availability (`/readyz` OK) | 99.9% / 30d | 5xx ratio > 2% for 5m |
| p95 latency on read endpoints | < 500 ms | p95 > 1 s for 10m |
| Triage time to verdict (auto path) | p95 < 60 s | queue age > 5 m |
| OPA decision availability | 99.95% | any OPA error (agents fail closed) |
| Audit write success | 100% | any failure pages on-call |
| LLM cost per incident | < budget set per tenant | 80% of tenant budget |

Metrics source: OTel to Tempo/Grafana (compose). Dashboards and alert rules are not yet provisioned.
