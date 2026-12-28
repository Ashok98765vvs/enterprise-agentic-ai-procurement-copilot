# Enterprise Agentic AI Procurement Copilot — Security v2.0

**Independent personal portfolio / interview practice project.** Synthetic data only; not affiliated with any employer, no live ERP/vendor access, no production deployment, and no enterprise security certification.

> **Current branch:** `feature/enterprise-ai-security-v2` (pull request targeting `main`).

## Overview
A controlled, offline-first agentic AI procurement copilot built with **FastAPI**, **LangGraph**, **LangChain Core**, **Pydantic**, and **SQLite**. Version 2.0 layers enterprise-inspired Zero-Trust security controls around the deterministic procurement workflow while preserving all existing features (offline mode, optional Ollama & Azure OpenAI adapters, dynamic Admin CRUD, CSV import/export, RAG policy retrieval, and mandatory human buyer approval with zero automatic PO execution).

## Version 2.0 Security Upgrades

1. **Identity & JWT Authentication (`app/jwt_utils.py`, `app/auth.py`)**
   - RFC 7519 **HS256 JWT** Bearer authentication (`POST /api/auth/token`) validating `alg` allowlist (rejects `alg: none`), signature (`hmac.compare_digest`), `exp`, `nbf`, `iat`, `iss`, `aud`, `sub`, `jti`, and server-side DB role cross-check.
   - **Five server-side roles**: `employee`, `buyer`, `finance`, `admin`, and **`auditor`** (read-only independent oversight).
   - **Fail-closed production mode** (`APP_ENV=production`): rejects missing/short (`<32` chars)/placeholder `JWT_SECRET` and forbids default `demo-*` credentials.
2. **Zero-Trust Agent & Tool Authorization (`app/security_context.py`, `app/tools.py`, `app/graph.py`)**
   - Immutable frozen `SecurityContext` (`user_id`, `role`, `request_id`, `frozenset(scopes)`) propagated through LangGraph via `ContextVar` (never serialized into LLM/state JSON).
   - Static tool allowlist (`inventory_lookup`, `supplier_lookup`, `policy_lookup`) with strict Pydantic argument schemas (`extra="forbid"`).
   - **Monotonic scope intersection** across chained tool calls + output sanitization (strips `grant_scopes`, `override_role`, `auto_approve`, forces `order_created: False`).
   - Three-layer authorization enforced at API, tool, and parameterized SQL (`WHERE`) layers — never by the LLM.
3. **Tamper-Evident Hash-Chained Audit Logging (`app/audit_chain.py`, `app/db.py`)**
   - `auth_audit` records `user_id`, `role`, `request_id`, `timestamp`, `agent_name`, `tool_name`, `action`, `resource`, `decision`, `reason`, redacted `detail`, `prev_hash`, and `event_hash` (`SHA-256(prev_hash | canonical_json(event))`).
   - Append-only SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers + `403` API guards on `DELETE`.
   - `GET /api/audit/verify` detects modified, deleted, or reordered records; `GET /api/audit/checkpoint` emits an optional HMAC-SHA256 signed checkpoint for external WORM export.
4. **Prompt Injection & RAG Security (`app/security.py`, `app/rag.py`, `app/llm.py`)**
   - Untrusted user text, retrieved policy docs, and tool outputs delimited with `<untrusted_data trust="none">` and closing-tag escaping.
   - **Indirect prompt-injection quarantine** excludes poisoned policy docs from LLM summarization while preserving deterministic policy gates (`PROC-01`, `PROC-02`, `PROC-03`).
   - Output grounding gate rejects fabricated `[POLICY-ID]` citations and restricted approval-bypass directives.
5. **DevSecOps (`.github/workflows/ci.yml`, `Dockerfile`, `requirements-security.txt`)**
   - Hardened non-root Dockerfile with read-only app/data directories.
   - CI pipeline template adds **Bandit SAST**, **pip-audit**, **secret scanning**, **unit/regression**, **security v1 + v2**, and **AI evaluation gates** before container build.

## Architecture Diagram (Version 2.0 Zero-Trust Security)

```mermaid
flowchart TB
  subgraph UntrustedEdge["Trust Boundary 1: Untrusted External Input"]
    U["Callers: Employee · Buyer · Finance · Admin · Auditor"]
    EXT["Prompt Text · HTTP Headers · Retrieved Policy Docs"]
  end

  subgraph IdentityBoundary["Trust Boundary 2: Authentication & Gateway"]
    MW["FastAPI Middleware<br/>X-Correlation-ID · nosniff · DENY · no-store<br/>Structured JSON Logs + Secret Redaction"]
    JWT["JWT HS256 Verifier (app/jwt_utils.py)<br/>Alg Allowlist · Signature · exp/nbf/iat · iss · aud"]
    CTX["Immutable SecurityContext (frozen dataclass)<br/>user_id · role · request_id · frozenset(scopes)"]
  end

  subgraph UntrustedLLM["Trust Boundary 3: Untrusted AI Layer"]
    WRAP["Delimiter Isolation<br/>&lt;untrusted_data trust='none'&gt; + tag escape"]
    QUAR["RAG Indirect Injection Quarantine<br/>(app/rag.py + app/security.py)"]
    LLM["Optional Model Adapter<br/>Offline Regex | Local Ollama | Azure v1"]
    GATE_OUT["Citation Grounding + Unsafe Directive Gate"]
  end

  subgraph ControlPlane["Trust Boundary 4: Deterministic LangGraph Workflow"]
    INV["inventory_agent"]
    SUP["supplier_agent"]
    FIN["finance_agent (Exact int cents)"]
    POL["policy_agent"]
    VAL["validation_agent<br/>PROC-01 · PROC-02 · PROC-03<br/>order_created = False"]
  end

  subgraph DataBoundary["Trust Boundary 5: Zero-Trust Tool & Data Layer"]
    TOOLS["Tool Allow-List (app/tools.py)<br/>Strict Pydantic Args · Monotonic Scope Intersection<br/>Output Sanitization (No PO / Raw SQL Tools)"]
    SQL[("SQLite Parameterized SQL<br/>owner_user_id · allowed_skus · approved=1 · ACLs")]
    AUDIT[("auth_audit (Append-Only)<br/>SHA-256 Hash Chain · SQLite Triggers<br/>Signed Checkpoint Export")]
  end

  U --> MW --> JWT --> CTX
  EXT --> WRAP --> LLM --> GATE_OUT
  EXT --> QUAR --> WRAP
  CTX --> INV
  INV -->|Shortage > 0| SUP --> FIN --> POL --> VAL
  INV -->|Sufficient or Unknown| VAL
  VAL -->|Compliant| BUYER["Mandatory Human Buyer Approval<br/>(No Auto-PO Tool Exists)"]
  INV & SUP & POL & VAL --> TOOLS --> SQL
  JWT & TOOLS & VAL --> AUDIT
  AUDIT --> AUDITOR["Auditor Verification (/api/audit/verify)"]
```

## Verified Test Results (Offline Mode, Python 3.14.0)

| Check | Result |
|---|---|
| Combined Pytest suite (`python -m pytest -q`) | **`96 passed, 0 failed, 0 skipped` in `1.39s`** |
| — `tests/test_app.py` (functional, mocks, admin CRUD) | `28 passed` |
| — `tests/test_evaluation_regression.py` (22 cases + 4 hit@2 + reports) | `28 passed` |
| — `tests/test_security.py` (RBAC, SQLi, injection, grounding, migration) | `26 passed` |
| — `tests/test_security_v2.py` (JWT, SecurityContext, RAG quarantine, audit chain) | `14 passed` |
| Evaluation gate (`python -m evaluation.run`) | **`gate_passed: True`** · Business: **`22/22`** · Retrieval Hit@2: **`4/4`** · Security: **`8/8`** · Median: **`2.66 ms`** |

> Full matrix, remediated findings, and unexecuted scan notes are in [docs/SECURITY_TEST_REPORT.md](docs/SECURITY_TEST_REPORT.md).

## Quick Start (Local Demo Mode)

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m evaluation.run --output-json evaluation/latest_offline_report.json --output-md evaluation/reports/eval_report.md
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Demo accounts (non-production only — **forbidden** when `APP_ENV=production`):
- `emp-001` (`demo-employee`), `emp-002` (`demo-employee-2`, scoped SKUs `P001, S001`), `buy-001` (`demo-buyer`), `fin-001` (`demo-finance`), `adm-001` (`demo-admin`), `aud-001` (`demo-auditor`).

Exchange a credential for a short-lived JWT Bearer token:
```bash
curl -s -X POST http://127.0.0.1:8000/api/auth/token \
  -H 'Content-Type: application/json' \
  -d '{"api_key":"demo-auditor"}'
```

## Documentation
- [Security Architecture & Diagram](docs/SECURITY_ARCHITECTURE.md)
- [Threat Model (STRIDE + AI Threats)](docs/THREAT_MODEL.md)
- [Authorization Matrix (5 Roles)](docs/AUTHORIZATION_MATRIX.md)
- [Tamper-Evident Audit Integrity](docs/AUDIT_INTEGRITY.md)
- [Security Test & Evaluation Report](docs/SECURITY_TEST_REPORT.md)
- [Interview Guide (v2.0)](docs/INTERVIEW.md)
- [API Reference](docs/API.md)
- [Deployment Runbook](docs/DEPLOYMENT.md)
