# Control mapping (ISO 27001:2022 Annex A, SOC 2 TSC, RBI cyber-security framework)

This maps platform features to control themes. It is a starting point for an auditor conversation, not a certification or evidence of compliance. Evidence for a real audit comes from a running deployment.

| Theme | Platform feature | ISO 27001 | SOC 2 | RBI |
|---|---|---|---|---|
| Access control, least privilege | Roles, separation of duties, per-tenant RLS | A.5.15, A.8.3 | CC6.1 | Access control |
| Logging and monitoring | Immutable audit chain, OTel traces with tenant_id | A.8.15, A.8.16 | CC7.2 | Audit logs |
| Incident management | Case lifecycle, timeline, approvals | A.5.24-A.5.27 | CC7.3-7.5 | Incident response |
| Change and approval | OPA gate, human approval, rollback per action | A.8.32 | CC8.1 | Change control |
| Evidence integrity | Hash manifests, custody chain, WORM store | A.5.28 | CC7.4 | Forensics |
| Vulnerability management | Trivy, gitleaks, dependency audit in CI | A.8.8 | CC7.1 | Vulnerability mgmt |
| Backup and recovery | `scripts/backup_restore_drill.sh`, DR runbook | A.8.13, A.5.30 | A1.2-A1.3 | BCP/DR |
| Data segregation | tenant_id everywhere, RLS | A.8.22 | CC6.1 | Data protection |

## Evidence export
`GET /api/v1/audit` style exports are not built. Today an auditor gets: the audit table (hash-chained; no verify tool is shipped yet, so verification is a manual SQL walk), custody records, and case timelines via SQL. A packaged report is future work.
