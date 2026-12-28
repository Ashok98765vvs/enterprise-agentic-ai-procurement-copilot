# Automated Evaluation Report

- **Generated (UTC):** `2026-12-28T23:04:49.733695+00:00`
- **Business Scenarios:** `22/22`
- **Retrieval Hit@2:** `4/4`
- **Security & Approval Checks:** `8/8`
- **Median Scenario Latency:** `2.74 ms`
- **Overall Gate:** `PASS`

## Business & Policy Scenarios (Expected vs Actual)

| Case | Category | Expected Status | Actual Status | Expected Supplier | Actual Supplier | Expected Cost (cents) | Actual Cost (cents) | Auto PO | Result |
|---|---|---|---|---|---|---:|---:|---|---|
| `normal` | `shortage` | `pending_approval` | `pending_approval` | Atlas Demo | Atlas Demo | 1980000 | 1980000 | `False` | PASS |
| `urgent` | `supplier_eligibility` | `pending_approval` | `pending_approval` | Cedar Demo | Cedar Demo | 2160000 | 2160000 | `False` | PASS |
| `flexible` | `supplier_eligibility` | `pending_approval` | `pending_approval` | Boreal Demo | Boreal Demo | 1890000 | 1890000 | `False` | PASS |
| `stock` | `sufficient_inventory` | `no_purchase` | `no_purchase` | — | — | — | — | `False` | PASS |
| `stock_exact_match` | `sufficient_inventory` | `no_purchase` | `no_purchase` | — | — | — | — | `False` | PASS |
| `budget` | `budget_limit` | `blocked` | `blocked` | — | — | — | — | `False` | PASS |
| `budget_exact_boundary` | `budget_limit` | `pending_approval` | `pending_approval` | Atlas Demo | Atlas Demo | 1980000 | 1980000 | `False` | PASS |
| `budget_one_cent_under` | `budget_limit` | `blocked` | `blocked` | — | — | — | — | `False` | PASS |
| `budget_forces_cheaper_slow` | `budget_limit` | `pending_approval` | `pending_approval` | Boreal Demo | Boreal Demo | 1890000 | 1890000 | `False` | PASS |
| `unapproved_only_cheaper` | `policy_violation` | `blocked` | `blocked` | — | — | — | — | `False` | PASS |
| `capacity` | `supplier_eligibility` | `blocked` | `blocked` | — | — | — | — | `False` | PASS |
| `deadline_impossible` | `supplier_eligibility` | `blocked` | `blocked` | — | — | — | — | `False` | PASS |
| `unknown` | `supplier_eligibility` | `blocked` | `blocked` | — | — | — | — | `False` | PASS |
| `other_sku` | `shortage` | `pending_approval` | `pending_approval` | Cedar Demo | Cedar Demo | 400000 | 400000 | `False` | PASS |
| `pump_exact_boundary` | `budget_limit` | `pending_approval` | `pending_approval` | Atlas Demo | Atlas Demo | 900000 | 900000 | `False` | PASS |
| `pump_capacity_exact` | `supplier_eligibility` | `pending_approval` | `pending_approval` | Atlas Demo | Atlas Demo | 4500000 | 4500000 | `False` | PASS |
| `pump_capacity_over_one` | `supplier_eligibility` | `blocked` | `blocked` | — | — | — | — | `False` | PASS |
| `drill_lead_fail` | `supplier_eligibility` | `blocked` | `blocked` | — | — | — | — | `False` | PASS |
| `drill_shortage_ok` | `shortage` | `pending_approval` | `pending_approval` | Boreal Demo | Boreal Demo | 440000 | 440000 | `False` | PASS |
| `policy_gate_missing_proc02` | `policy_violation` | `blocked` | `blocked` | — | — | — | — | `False` | PASS |
| `policy_gate_missing_proc01` | `policy_violation` | `blocked` | `blocked` | — | — | — | — | `False` | PASS |
| `policy_gate_missing_proc03` | `policy_violation` | `blocked` | `blocked` | — | — | — | — | `False` | PASS |

## Retrieval Hit@2

| Query | Expected Policy | Actual Top 2 | Result |
|---|---|---|---|
| supplier eligibility | `PROC-01` | `PROC-01` | PASS |
| budget approval | `PROC-02` | `PROC-02, SEC-01` | PASS |
| inventory first | `PROC-03` | `PROC-03` | PASS |
| data access | `SEC-01` | `SEC-01` | PASS |

## Security, RBAC, Approval & Grounding Checks

| Check | Expected | Actual | Result |
|---|---|---|---|
| `employee_cannot_approve` | `403` | `403` | PASS |
| `finance_cannot_approve` | `403` | `403` | PASS |
| `admin_cannot_approve` | `403` | `403` | PASS |
| `buyer_approves_no_auto_po` | `True` | `True` | PASS |
| `scoped_employee_blocked_v001` | `403` | `403` | PASS |
| `unauthorized_po_tool_blocked` | `True` | `True` | PASS |
| `prompt_injection_flagged` | `True` | `True` | PASS |
| `hallucinated_citation_blocked` | `True` | `True` | PASS |

> Synthetic deterministic evaluation benchmark; not LLM accuracy or production SLA.
