# Enterprise Agentic AI Procurement Copilot

**Independent personal portfolio / interview practice project.** Not affiliated with any employer; no company data, proprietary policies, live vendors, ERP access, or purchasing authority. All records and policy text are synthetic.

## Overview
A controlled, offline-first agentic AI procurement copilot built with **FastAPI**, **LangGraph**, **LangChain Core**, **Pydantic**, and **SQLite**. An employee submits a procurement request, specialist workflow nodes check inventory, evaluate approved suppliers using exact integer cents, retrieve ACL-scoped policy citations, and hold eligible recommendations for **human buyer approval** (`order_created: false` — no purchase order is ever automatically executed).

### What's New in v3.0 (Security, RBAC & Automated Evaluation Upgrade)
1. **Per-User RBAC at the SQL and Tool Layers (`app/auth.py`, `app/tools.py`, `app/db.py`)**
   - Four server-side roles: **Employee**, **Buyer**, **Finance**, and **Administrator** (with a fifth scoped employee account `emp-002` demonstrating row-level SKU restriction and approved-only supplier filtering).
   - Individual API keys stored as SHA-256 hashes in SQLite (`users` table) and compared with `secrets.compare_digest`. Client-supplied headers (`X-Role`, `X-User-Id`) and prompt claims are never trusted.
   - Strict static tool allow-list (`inventory_lookup`, `supplier_lookup`, `policy_lookup`) with zero PO-creation, payment, or raw-SQL tools.
   - Dedicated `auth_audit` log recording every allow/deny auth and tool-execution decision with `correlation_id`.
   - New read-only **Finance Oversight** endpoints (`/api/finance/*`) and **Admin Security Audit & Users** endpoints (`/api/admin/security-audit`, `/api/admin/users`).
2. **Automated AI Evaluation & CI/CD Regression Gates (`evaluation/`, `tests/test_evaluation_regression.py`, `.github/workflows/ci.yml`)**
   - Expanded **22-scenario** evaluation dataset covering sufficient inventory, exact stock match, shortages, supplier eligibility, capacity/lead boundaries, budget boundaries (exact & 1 cent under), unapproved supplier rejection, and missing policy gate violations.
   - Generates **expected-vs-actual** JSON and Markdown reports (`evaluation/latest_offline_report.json`, `evaluation/reports/eval_report.md`).
   - GitHub Actions workflow runs separate unit/regression, security, and AI evaluation jobs and gates Docker container builds on all checks passing.
3. **Enterprise Production Readiness (`app/logging_utils.py`, `app/security.py`, `app/llm.py`, `app/main.py`)**
   - Structured JSON logging with secret redaction, `X-Correlation-ID` propagation across HTTP → LangGraph → Tools → SQLite audit logs, and security headers (`nosniff`, `DENY`, `no-referrer`).
   - Defense-in-depth prompt-injection flagging and **hallucination grounding gate** that rejects LLM summaries citing unverified `[POLICY-ID]` tags.
   - Strict `extra="forbid"` Pydantic schemas, exact Python `int` cent arithmetic, and non-destructive schema migrations for existing SQLite databases.

## Demo Users (Local Portfolio Only)

| User ID | Name | Role | Default Key | Data-Layer Scope |
|---|---|---|---|---|
| `emp-001` | Alice Operations | `employee` | `demo-employee` | Full demo catalog (`*`), own requests only, `public` policies |
| `emp-002` | Bob Safety | `employee` | `demo-employee-2` | SKUs `P001, S001` only, approved suppliers only, own requests only, `public` policies |
| `buy-001` | Carol Procurement | `buyer` | `demo-buyer` | All requests, approve/reject (`order_created: false`), `public` + `procurement` policies |
| `fin-001` | David Finance | `finance` | `demo-finance` | Read-only `/api/finance/*` oversight & spend exposure, `public` + `finance` policies |
| `adm-001` | Eve Admin | `admin` | `demo-admin` | Catalog/policy CRUD, CSV import/export, RAG refresh, users & audit logs (cannot approve) |

## Quick Start

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -v
python -m evaluation.run --output-json evaluation/latest_offline_report.json --output-md evaluation/reports/eval_report.md
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** (UI), **http://127.0.0.1:8000/docs** (Swagger), or **http://127.0.0.1:8000/health**.

Default mode is **offline deterministic** (`MODEL_MODE=offline`, zero external calls or API cost). Optional adapters:
- **Local Ollama (`MODEL_MODE=ollama`)**: calls local `/api/chat` (`qwen2.5:3b` tested) with `_OllamaDraft` (`budget_usd` converted via Python `Decimal` to exact integer cents) and automatic deterministic fallback.
- **Azure OpenAI v1 (`MODEL_MODE=azure`)**: mock-tested adapter (not live-tested).

## Architecture Overview

```mermaid
flowchart LR
  U[Users: Employee / Buyer / Finance / Admin] -->|X-API-Key + X-Correlation-ID| API[FastAPI + Pydantic Strict]
  API --> AUTH[Server-Side RBAC & Key Hash Check]
  AUTH --> LOG[Structured JSON Logs + Redaction]
  AUTH --> LLM[Untrusted LLM Draft / Summary<br/>Offline / Ollama / Azure]
  LLM --> GUARD[Injection Flags + Citation Grounding Gate]
  AUTH --> GRAPH[LangGraph Controlled Workflow]
  GRAPH --> TOOLS[Authorized Tool Allow-List<br/>No PO / No Raw SQL Tools]
  TOOLS --> SQL[(SQLite + SQL-Layer Row/ACL Filters<br/>Exact Integer Cents)]
  SQL --> GATE[Deterministic Policy Validation<br/>PROC-01 / PROC-02 / PROC-03]
  GATE -->|Compliant| HUMAN[Pending Buyer Approval<br/>order_created = false]
  GATE -->|Violation / Shortage Fail| BLOCK[Blocked / No Purchase]
  SQL --> AUD[(Operational + Auth Audit Logs)]
  TOOLS --> AUD
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full LinkedIn-ready diagram and data flow details.

## Verified Test Results (Offline Mode, Python 3.14.0)

| Check | Command | Measured Result |
|---|---|---|
| Full Pytest suite (unit, integration, regression, security) | `python -m pytest -q` | **`82 passed in 1.16s`** (`test_app.py`: 28, `test_evaluation_regression.py`: 28, `test_security.py`: 26) |
| Automated AI evaluation gate | `python -m evaluation.run --output-json evaluation/latest_offline_report.json --output-md evaluation/reports/eval_report.md` | **`gate_passed: True`** · Business: **`22/22`** · Retrieval Hit@2: **`4/4`** · Security: **`8/8`** · Median latency: **`2.7 ms`** |
| Business categories | — | `shortage`: `3/3` · `supplier_eligibility`: `8/8` · `sufficient_inventory`: `2/2` · `budget_limit`: `5/5` · `policy_violation`: `4/4` |
| Frontend JS syntax | `node --check` on `<script>` in `app/static/index.html` | **`JS: OK`** |

> Full expected-vs-actual tables are in [evaluation/reports/eval_report.md](evaluation/reports/eval_report.md) and [docs/TEST_REPORT.md](docs/TEST_REPORT.md). These are synthetic deterministic checks, not live LLM accuracy or production SLA benchmarks.

## Implemented vs Future Improvements

| Implemented (Verified Locally) | Future Enterprise Improvements (Not Implemented) |
|---|---|
| Per-user RBAC (Employee, Buyer, Finance, Admin) with SQL + tool enforcement | OIDC / Microsoft Entra ID per-user SSO & JWT verification |
| SHA-256 hashed demo API keys & constant-time comparison | Managed KMS/Key Vault secrets & passwordless managed identity |
| Parameterized SQLite queries + non-destructive migrations | Managed PostgreSQL with native Row-Level Security (RLS) & Alembic migrations |
| Prompt-injection detection & citation-grounding gate | Dedicated prompt-shield service & adversarial red-team benchmarks |
| Structured JSON logs, secret redaction & `X-Correlation-ID` | OpenTelemetry collector, SIEM export, SLO alerting dashboards |
| Exact integer-cent arithmetic & mandatory human approval (`order_created: false`) | Idempotency keys, live ERP integration, stock reservation & LangGraph checkpointer |
| 22-case eval dataset, expected-vs-actual reports, gated CI template | Live-LLM statistical accuracy benchmarks & signed/pinned container releases |

## Project Layout
- `app/auth.py` — per-user principals, 4-role RBAC matrix, SHA-256 key verification
- `app/tools.py` — static allow-listed tool execution layer with audit logging
- `app/security.py` — prompt-injection telemetry, hallucination citation gate, invariants
- `app/logging_utils.py` — structured JSON formatter, correlation ContextVars, secret redaction
- `app/db.py` — parameterized SQLite persistence, non-destructive migrations, SQL-layer RBAC
- `app/graph.py` — deterministic LangGraph workflow with RBAC-gated tool nodes
- `app/llm.py` — offline / Ollama / Azure adapters with grounding & injection checks
- `app/rag.py` — sparse cosine retrieval with policy classification ACL filtering
- `app/main.py` — FastAPI routes, security headers, Finance & Admin governance endpoints
- `evaluation/` — 22-scenario dataset, runner, JSON & Markdown expected-vs-actual reports
- `tests/` — `test_app.py`, `test_evaluation_regression.py`, `test_security.py`
- `.github/workflows/ci.yml` — gated CI/CD pipeline blocking container builds on failure

## Documentation
- [Architecture Diagram](docs/ARCHITECTURE.md)
- [API Reference](docs/API.md)
- [Security & Threat Model](docs/SECURITY.md)
- [Verification & Test Report](docs/TEST_REPORT.md)
- [Deployment Runbook](docs/DEPLOYMENT.md)
- [Interview Guide](docs/INTERVIEW.md)
