# Threat model (STRIDE, per trust boundary)

Scope: the code in this repo. Status column says what is enforced by a test, what is by design only, and what is open.

| Boundary | Threat | Control | Status |
|---|---|---|---|
| Browser → API | Spoofed identity (S) | RS256 JWT checked against Keycloak JWKS, issuer + audience pinned | tested |
| Browser → API | Privilege escalation (E) | Role claim checked per route; separation of duties in orchestrator | tested |
| Tenant A → tenant B data | Information disclosure (I) | Postgres RLS (`FORCE`), app role without BYPASSRLS, `tenant_id` in every key | tested (cross-tenant test) |
| API → API | Noisy neighbour / DoS (D) | Per-tenant token bucket (`quota.py`), 429 problem+json | unit tested; per replica only |
| Alert/intel text → LLM | Prompt injection (T) | Input guard, schema-validated output, large model cannot close cases, only rules or humans close | eval: injection_missed = 0 on synthetic set |
| LLM → action | Agent runs something harmful (E) | OPA decision before every containment; Tier 0 never automatic; unknown asset treated as Tier 0; OPA outage = deny | tested incl. real OPA |
| Analyst → audit log | Repudiation (R) | Append-only, hash-chained audit; app role has no UPDATE/DELETE | tested |
| Evidence at rest | Tampering (T) | SHA-256 manifest, custody hash chain, Object Lock contract | contract tested on a fake; real MinIO/S3 NOT tested |
| Threat-intel feed → hunts | Query injection (T) | Indicator validator, hunts are read-only, fuzzy hits re-validated | tested |
| Supply chain | Compromised dependency/image (T) | Trivy, gitleaks in CI; pip-audit/npm audit/Semgrep in CI | configured, not yet run in Actions |
| Secrets | Leak (I) | Gitleaks; no real secrets in repo; OpenBao present | API does not read OpenBao yet |

## Known gaps
- Dev login uses the password grant. Production must use authorization code + PKCE.
- Audit chain has no writer lock; concurrent writers can fork the chain under heavy load.
- Rate limits are per replica.
- Cosign signing and Falco rules are documented, not deployed.
