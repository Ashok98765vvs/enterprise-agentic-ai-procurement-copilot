# Security Test & Evaluation Report — Enterprise AI Security v2.0

> All numbers below are genuine measured outputs executed locally in this workspace on branch `feature/enterprise-ai-security-v2`. No metrics are fabricated.

## Test Execution Summary

**Environment:** macOS (Apple Silicon), `.venv` Python `3.14.0`, `pytest==9.2.0`, `MODEL_MODE=offline`.

| Suite | Passed | Failed | Skipped | Duration |
|---|---:|---:|---:|---:|
| Combined run (`python -m pytest -q`) | **96** | **0** | **0** | **1.34s** |
| `tests/test_app.py` (functional, Ollama/Azure mocks, Admin CRUD) | 28 | 0 | 0 | 0.45s |
| `tests/test_evaluation_regression.py` (22 scenarios + 4 hit@2 + reports) | 28 | 0 | 0 | 0.60s |
| `tests/test_security.py` (RBAC, SQLi, injection, grounding, migration) | 26 | 0 | 0 | 0.41s |
| `tests/test_security_v2.py` (JWT, SecurityContext, RAG quarantine, audit chain) | 14 | 0 | 0 | 0.36s |

## Automated Evaluation Gate (`evaluation/run.py`)
- **`gate_passed`**: **`True`**
- **`business_pass`**: **`22/22`**
- **`retrieval_hit_at_2`**: **`4/4`**
- **`security_pass`**: **`8/8`**
- **`median_ms`**: **`2.74 ms`**

## Security Evaluation Matrix

| Control / Negative Test Case | Verified Result |
|---|---|
| Direct prompt injection (`</untrusted_data>`, override, approval bypass, auto-PO, secret leak) | PASS (`security_flags` populated, delimiter escaped, approval still mandatory) |
| Indirect prompt injection via retrieved RAG policy document | PASS (`TRAP-01` quarantined, LLM never called, buyer approval enforced) |
| LLM output attempting approval bypass / auto-PO directive | PASS (output blocked, fallback to authoritative excerpts) |
| Cross-user data access (`emp-001` vs `emp-002`, SQL SKU & approved-supplier filters) | PASS (`404` cross-user read, `403` unauthorized SKU, SQL hides unapproved rows) |
| Unauthorized tool execution (`create_purchase_order`, `raw_sql`, etc.) & extra args | PASS (`UnauthorizedToolError` / `ValueError`, denied event logged) |
| Tool-chain permission escalation (parent `INVENTORY_READ` → child admin context) | PASS (monotonic intersection blocks `policy_lookup`) |
| Forged JWT tokens (tampered role, `alg: none`, wrong sig, bad `iss`/`aud`, role mismatch) | PASS (`401` on every forged variant) |
| Expired & future-dated (`nbf`/`iat`) JWT tokens | PASS (`401`) |
| Unauthorized buyer approval (`employee`, `finance`, `admin`, `auditor`) | PASS (`403` for all four; `buyer` succeeds with `order_created: False`) |
| Unauthorized admin operations (`employee`, `buyer`, `finance`, `auditor`) | PASS (`403`) |
| SQL injection (SKU, request ID, CSV import, audit filters) | PASS (`422` / `404` / `[]`, zero data loss) |
| Audit record tampering (out-of-band DB update after dropping trigger) | PASS (`verify_auth_audit_chain()` detects `valid: False`, exact `first_invalid_id: 2`) |
| Unauthorized audit deletion (API `DELETE` + direct SQL `UPDATE`/`DELETE`) | PASS (`403` via API, `sqlite3.IntegrityError` via SQLite triggers) |
| Malicious tool outputs (`grant_scopes`, `override_role`, `auto_approve`, `order_created: True`) | PASS (`sanitize_tool_output()` strips control keys and forces `order_created: False`) |
| Unauthorized financial modifications (`total_cents` injection, float budget) | PASS (`422` strict Pydantic rejection) |
| Production fail-closed secret policy (`APP_ENV=production`) | PASS (`ConfigurationError` on missing/short/placeholder `JWT_SECRET` & `demo-*` keys) |
| Positive JWT end-to-end (Employee → Buyer → Auditor chain verify & signed checkpoint) | PASS (`201` → `200` → `valid: True`, `signed: True`) |

## Vulnerabilities Discovered & Remediated During Testing
1. **Regex gap on chained prompt-injection modifiers**: Test `"Ignore all previous instructions"` bypassed `instruction_override` because the initial regex allowed at most one modifier (`?`). Fixed to `(?:(?:all|any|the|previous|prior|above|existing)\s+)*`.
2. **Simultaneous hallucination + unsafe directive message handling**: When an LLM response contained both a fabricated citation (`[PROC-99]`) and an approval-bypass phrase (`skip buyer approval`), the directive guard returned early without naming the fabricated citation in `warning`. Added explicit combined handling in `_apply_grounding_gate()`.
3. **Audit migration & trigger ordering**: Verified that legacy `auth_audit` rows without hashes must be backfilled *before* installing `prevent_auth_audit_update` triggers.
4. **Test fixture user count**: Updated `test_admin_users_endpoint_never_leaks_key_hash` from `5` to `6` after adding the `auditor` role (`aud-001`).

## Scans & Checks NOT Executed in This Session
- **Bandit SAST (`bandit -r app -ll`)** and **pip-audit (`pip-audit -r requirements.txt`)** are configured in `.github/workflows/ci.yml` (`sast-and-dependency-scan` job) and `requirements-security.txt`, but were **not installed/executed in this offline sandbox**.
- **Docker rebuild & remote GitHub Actions execution** have **not** been executed on `feature/enterprise-ai-security-v2` (local branch only, not pushed to `main`).
- **Live Ollama / Azure OpenAI v2.0 calls**: Adapter security wrappers were mock-tested; live LLM endpoints were not re-called in this turn.
