# Pilot plan (4 weeks)

1. Week 0: read-only connectors to the customer SIEM/EDR, shadow mode (agents propose, nothing executes).
2. Weeks 1-2: record baseline MTTR and analyst hours per alert from the customer's own tickets.
3. Week 3: enable auto-triage and approval-gated containment on a non-critical OU. Tier 0 stays excluded.
4. Week 4: compare MTTR, false-positive rate, analyst-confirmed precision/recall against the baseline.

Exit criteria (to agree with the customer): precision and FPR measured on their data with a real model. The 0.786 precision from the synthetic eval is a heuristic-backend baseline and is not a claim about real accuracy.
