# API reference and admin guide
The live OpenAPI spec is served at `/docs` and `/openapi.json` from the running API. Errors are RFC 9457 problem+json. Every route needs a bearer JWT with a `tenant_id` claim. Roles: admin, analyst, approver, auditor, read-only.
Admin: manage users and roles in Keycloak; manage quotas in `quota.py` (rate, burst); usage counters per tenant are in `quota.limiter.usage` (in-process, not yet exported or billed).
