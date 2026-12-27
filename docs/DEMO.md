# Demo guide

## Part 1: Workbench walkthrough (about 8 minutes, no lab needed)

Start it fresh (WSL with Docker, from the repo root): `make workbench`. Wait until
`docker logs secops-seed-1` prints `seeded` (about 2 minutes on a laptop), then open http://localhost:3001.
The seed runs 11 synthetic alerts through the real pipeline: triage, investigation, evidence collection,
the OPA policy gate and containment. The verdicts, actions and audit entries all come from that run.
Sign-in buttons for the demo accounts are on the login page (development realm only).

| Step | Sign in as | Click | Say |
|---|---|---|---|
| 1 | `analyst` | Login page | "Humans govern, machines execute." Keycloak OIDC; every role sees a different product. |
| 2 | | **Overview** | The pipeline strip shows real counts at each stage: ingest, triage, investigate, policy gate, contain, audit. Agents resolved most incidents; the actions that need a human wait in the approval queue. |
| 3 | | **Live agent activity** | Agents, policy and people, each labelled. Nothing is anonymous. |
| 4 | | Press **Ctrl+K**, type `LSASS`, Enter | Jump straight to an incident. |
| 5 | | Incident page, **Agent reasoning path** | Tiered triage: the guard and rules run first for free; models only when needed. The stage that decided is highlighted. Cost per incident is in Details. |
| 6 | | **Attack graph** | Blast radius from the CMDB graph. When a Tier-0 crown jewel is reachable, broad automatic actions are blocked. |
| 7 | | **Incidents**, open *Encoded PowerShell on dc-1* | Tier-0 host: the policy **denied** automatic isolation. Safe by default. |
| 8 | | **Approvals** | The analyst sees the request but cannot approve it: separation of duties. |
| 9 | `approver` | **Approvals**, *Approve patch* | The policy re-checks and the action runs. Every decision is audited. |
| 10 | | *Credential dumping on web-1*, **Roll back** on `isolate_host` | Every containment action is reversible. |
| 11 | `auditor` | **Audit trail**, *Export signed copy* | The hash chain is re-verified on export and signed with an HMAC. |
| 12 | | **Integrations** | What is live and what is a stand-in, said plainly. |

Honest limits to say out loud if asked: the language model is the rules-based stand-in unless an
`ANTHROPIC_API_KEY` is configured; SIEM search, ticketing and the EDR are stand-ins in this mode (the
Integrations page says so); the data is synthetic. Part 2 shows the real Wazuh EDR path.

Reset between rehearsals with `make workbench` again (approvals and rollbacks change the data).

## Part 2: attack to contained incident, then rollback (about 3 minutes live)

Everything below ran for real on the lab: Wazuh manager and agent, Keycloak, OPA, NATS, Neo4j, Postgres.
Triage uses the heuristic stand-in model unless `ANTHROPIC_API_KEY` is set; the case timeline names the backend.

## Run it
`make demo` (WSL or Linux with Docker; NOT yet run end to end from a clean machine, only its parts), or with the stack already up:
`cd apps/api && uv run python ../../scripts/lab_full_flow.py`. UI: http://localhost:3001, log in as `approver` / `approver`.

## Story
| Time | What you show | What is happening |
|---|---|---|
| 0:00 | Terminal: the lab host reaches the internet | baseline |
| 0:15 | Run the attack (cron persistence plus a staged downloader on `lab-host`) | real files appear in a Wazuh-monitored folder |
| 0:18 | Queue page: new case "File added to the system" | Wazuh alert, NATS, worker, triage, case |
| 0:25 | Open the case: timeline shows the triage verdict and the backend that produced it | stand-in or real model, never hidden |
| 0:30 | Approvals page: isolate `lab-host`, reason `blast_radius_over_threshold` | OPA says a human must decide because the host can reach other assets |
| 0:45 | Approve as `approver` | requester is the agent, approver is a person; the policy checks they differ |
| 0:50 | Terminal: firewall rule present, egress blocked, manager link still up | real containment through Wazuh active response |
| 1:30 | Incident page: **Roll back** on the isolation | compensation restores the host |
| 2:00 | Case narrative (`/cases/{id}/narrative`) and the audit export | grounded story; hash-chained audit with an HMAC |

## If something fails
- No case in 30 s: `docker logs secops-wazuh-shipper-1` and `secops-worker-1`.
- Agent shows disconnected: `docker restart secops-lab-lab-host-1`.
- Approvals empty: the alert was triaged as a false positive (see the timeline).
- WSL idle shutdown stops containers: keep a WSL terminal open.

## Measured on this machine (3 runs, one laptop VM)
| Step | Measured |
|---|---|
| Attack to case and proposal | 2 to 3 s |
| Approve to executed | about 1 s |
| Approve to host verified isolated | about 11 s (includes the check itself) |
| Rollback to host verified restored | about 8 s |
The numbers come from `docs/evidence/full-flow.txt`. There is no manual-baseline comparison, so no MTTR improvement is claimed.
