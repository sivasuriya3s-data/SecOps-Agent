# Demo: attack to contained incident, then rollback (about 3 minutes live)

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
| 1:30 | Call rollback (API only, no UI button yet) (`POST /api/v1/approvals/{id}/rollback`) | compensation restores the host |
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
