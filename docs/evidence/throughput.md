# Alert throughput, measured

Command: `scripts/bench_alerts.py N` on the production stack (`deploy/production`), see the usage note in the script.
Each alert goes over HTTPS to `POST /api/v1/alerts`, through NATS, the worker, rule-based triage, the policy engine
and the asset graph, and ends as a triaged case with a proposed action. The run ends when every alert is a case.

**Conditions:** one 8-core virtual machine (WSL2) that also ran Postgres, Neo4j, NATS, OPA, Keycloak and the web app;
one customer; synthetic alerts, half malicious and half benign; **no AI model** (rules only); alerts on distinct hosts.

| Setup | Alerts per second, processed end to end |
|---|---|
| Before tuning: 1 worker process, 8 threads | 15 to 18 |
| After the changes below: 2 processes, 8 threads each (shipped default) | 32 to 37 |
| 4 processes, 4 threads each | 48 |
| 4 processes, 2 threads each | 53 |

What the measurements showed and what changed:
- Each worker process was pinned at one CPU core running Python, so more processes scale it (`WORKERS` in `.env`).
- Up to 9 database connections were waiting on one customer's audit-chain lock. Audit entries are now queued and written as
  one batch at the end of the transaction (same hash chain, verified by test), and the model and policy calls moved ahead of
  any write, so a slow model call no longer holds up the customer's other alerts.
- The triage graph was rebuilt for every alert (about 6 ms); it is now built once. The policy engine connection is reused.

**Limits of this result.** Rules-only triage; with an AI model, throughput is set by the model's response time and
`WORKER_PARALLEL` (threads overlap the waiting). One customer's alerts share one audit chain, so a single customer cannot
go much beyond what the lock allows. Alerts about one host are handled one at a time on purpose. No claim is made about
events per second, a larger server, or a second machine.
