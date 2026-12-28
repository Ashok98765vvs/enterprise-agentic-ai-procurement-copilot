# Verification & Test Report

> All numbers below are actual measured outputs executed locally in this workspace. No metrics or results are fabricated.

## Latest Run — v3.0 Security, RBAC & Automated Evaluation Upgrade

**Environment:** macOS (Apple Silicon), `.venv` Python `3.14.0`, `pytest==9.2.0`, `MODEL_MODE=offline`.

### 1. Pytest Suite (`tests/test_app.py`, `tests/test_evaluation_regression.py`, `tests/test_security.py`)
- Command: `.venv/bin/python -m pytest -q`
- Result: **`82 passed in 1.16s`**
  - Existing application & Ollama/Azure/Admin tests (`tests/test_app.py`): **28 passed**
    - *Note on existing test update*: `test_ollama_policy_mock_and_fallback` previously mocked Ollama citing `[PROC-02]` for the query `"supplier eligibility"`, which only retrieved `[PROC-01]`. The new citation grounding gate properly blocked unsupplied `[PROC-02]`. The mock text in `test_app.py` was updated to cite only supplied `[PROC-01]`, while unsupplied citation blocking is explicitly verified in `tests/test_security.py`.
  - Automated evaluation regression suite (`tests/test_evaluation_regression.py`): **28 passed** (22 parametrized scenarios + 4 retrieval hit@2 checks + report generation test + category breakdown test).
  - Security & RBAC suite (`tests/test_security.py`): **26 passed** (4-role identity, per-user isolation, SQL-layer SKU & approved-supplier filters, Finance oversight & SoD, policy classification ACLs in SQL & RAG, 7 unauthorized tool names blocked & audited, scoped employee tool denial, no `key_hash` leak, SQLi checks, privilege escalation header/extra-field rejection, prompt injection flags, hallucinated citation blocking for Ollama & Azure mocks, exact integer-cent & no-auto-PO invariants, `X-Correlation-ID` & security headers, JSON secret redaction, and non-destructive legacy SQLite migration).

### 2. Automated Evaluation Report (`evaluation/run.py`)
- Command: `.venv/bin/python -m evaluation.run --output-json evaluation/latest_offline_report.json --output-md evaluation/reports/eval_report.md`
- Measured Output:
  - **`gate_passed`**: `True`
  - **`business_pass`**: **`22/22`**
    - `shortage`: `3/3`
    - `supplier_eligibility`: `8/8`
    - `sufficient_inventory`: `2/2`
    - `budget_limit`: `5/5`
    - `policy_violation`: `4/4`
  - **`retrieval_hit_at_2`**: **`4/4`**
  - **`security_pass`**: **`8/8`**
  - **`median_ms`**: **`2.7 ms`**
- Generated Reports:
  - [latest_offline_report.json](../evaluation/latest_offline_report.json)
  - [eval_report.md](../evaluation/reports/eval_report.md)

### 3. Frontend JavaScript Syntax Check
- Command: `node --check` on extracted `<script>` block from `app/static/index.html`
- Result: **`JS: OK`**

## Previously Recorded Results (Pre-v3.0 History)
- Prior v2.x runs (Ollama `qwen2.5:3b` live integration and dual Docker container tests) are preserved in git history (`6995d7b`, `5d7d756`). **Live Ollama and Docker builds were NOT re-executed during this v3.0 upgrade turn.**

## Remaining Untested Items & Limitations
- **Docker container build & GitHub Actions CI (`ci.yml`)**: Updated with gated jobs (`unit-and-regression-tests`, `security-tests`, `ai-evaluation-gate` → `build-container`), **not executed on GitHub Actions or rebuilt in Docker in this session**.
- **Interactive browser click-through**: HTML and JS syntax were checked; no live headless browser session was run for the new Finance / Security Audit / Users tabs.
- **Live Azure OpenAI / Foundry & live Ollama v3.0**: Adapter contracts are mock-tested in v3.0 (including hallucination blocking); live LLM endpoints were not re-called in this session.
- **Synthetic benchmark scope**: 22 deterministic business/policy scenarios, 4 retrieval queries, and 8 security checks are regression gates — not a statistically valid LLM accuracy, red-team, load, or SLA benchmark.
- **Python version difference**: Local `.venv` runs Python `3.14.0`; `Dockerfile` and `.github/workflows/ci.yml` target Python `3.12`.
