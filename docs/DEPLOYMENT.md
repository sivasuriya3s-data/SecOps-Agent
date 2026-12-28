# Deploying SecOps Workbench on a server

One Linux server, Docker, and a domain name. The whole product runs behind one HTTPS address.

## What you need

| | Minimum | Recommended |
|---|---|---|
| Memory | 4 GB | 8 GB |
| CPU | 2 cores | 4 cores |
| Disk | 40 GB SSD | 100 GB SSD |

- Ubuntu 22.04 or later (any distribution with Docker Engine and the Compose plugin works).
- A DNS name pointing at the server, with ports 80 and 443 open. Certificates are then automatic.
- Nothing else needs to be open except your own SSH access.

## Install

```bash
git clone <this repository> secops && cd secops/deploy/production
./install.sh
```

It asks for the domain, your organisation and the first administrator, generates every password, starts the
product and prints a temporary password. Sign in, choose your own password, and set up an authenticator app.

**Then copy `deploy/production/.env` somewhere safe that is not this server.** Without its `SECRET_KEY`, the
connector passwords in a backup cannot be read.

## First hour

Everything from here is in the app. **Settings > Get started** lists the steps:

1. **Assets:** upload a CSV of your hosts with a tier from 0 (critical) to 3 (low). A host that is not listed is
   treated as critical, and agents never touch it on their own.
2. **API keys:** create an ingest key and point your tools at `POST /api/v1/alerts`. For Wazuh, use the script in
   `deploy/integrations/wazuh/custom-secops`; the setup is in its header.
3. **Connectors:** EDR, SIEM search, ticketing, response webhook, notifications, and an AI model.
4. **Team:** add people. Give at least one other person the Approver role: nobody can approve their own request.
5. **Response policy:** at first a person approves every action. Allow safe actions to run on their own when you
   are ready.

Connectors on private addresses (10.x, 192.168.x) are refused until you set `ALLOW_PRIVATE_CONNECTORS=true` in
`.env` and run `./secops start`. Do this only when the server belongs to one organisation. On a server you share
between customers, it would let one of them reach your network.

## Response webhook

Actions without a native connector (block a domain or hash, revoke sessions, patch) are posted to your SOAR,
firewall or identity automation as JSON: `{"op": "do" | "undo" | "test", "type", "target", "params"}`.
Check `X-SecOps-Signature`, which is HMAC-SHA256 of `<X-SecOps-Timestamp>.<body>` with your signing key, and
reject old timestamps. **Answer 2xx only when the action is really done.** Anything else is recorded as failed.

## Running it

| Task | Where |
|---|---|
| People, roles, password and authenticator resets | **Team** |
| Customers, usage, suspend or delete | **Platform** |
| Server health, failed alerts, backup now, audit verification | **Platform** |
| Restore a backup | `./secops restore STAMP` (it stops the product, so it cannot run inside it). It checks the backup first, keeps a safety copy of what is there now in `backups/*.safety`, then replaces it. A drill restored 26,000 audit entries in about a minute |
| Update | `git pull && ./secops update` (backs up first) |
| Logs | `./secops logs [service]` |
| Locked out administrator | `./secops reset-password USER` |
| Uptime monitor | `GET https://your-domain/healthz` |

Backups run daily into `deploy/production/backups` and are kept 14 days. They are on the same disk as the data:
**copy them to another machine.**

## Capacity

Measured on one 8-core virtual machine that also ran every other service, with rule-based triage and one
customer (`docs/evidence/throughput.md`): about **50 alerts per second** end to end with four worker
processes, about 35 with the default two. With an AI model connected, speed is set by the model's response time.

- No AI model, or a very fast one: the work is CPU-bound, so raise `WORKERS` in `.env` (one process per spare core).
- A slow model: raise `WORKER_PARALLEL` (threads overlap the waiting).
- Apply with `./secops start`. Alerts about the same host are handled one at a time, on purpose.

## Security notes

- Only ports 80 and 443 are published. Databases, the queue and the policy engine are on a network with no route
  in or out.
- The API that handles alerts has no cross-customer database access and no rights over users. Those belong to a
  separate control service.
- The sign-in provider's own admin console is blocked from outside.
- Sign-in sessions last at most 10 hours. Disabling someone ends their session; a page already open can keep
  working for up to 5 minutes.

## Known limits

- One server. There is no failover; recovery is a restore. The Helm chart in `deploy/helm` is not production-ready.
- A cloud firewall in front of the server is still your job, as is keeping the host patched.
- Third-party parts carry their own licences (Neo4j Community is GPLv3, for example). Have them reviewed before
  you distribute the product rather than host it.
