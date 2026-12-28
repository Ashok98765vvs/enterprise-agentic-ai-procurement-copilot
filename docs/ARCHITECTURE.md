# Architecture — Enterprise Agentic AI Procurement Copilot (v3.0)

> Independent portfolio / training project using synthetic data only. Zero live vendor, ERP, or purchasing authority.

## LinkedIn-Ready Architecture Diagram

```mermaid
flowchart TB
  subgraph Client["Users & Roles (Never Trusted from Headers/Prompts)"]
    EMP["Employee<br/>(Scoped SKUs, Own Requests)"]
    BUY["Buyer<br/>(Approve / Reject Only)"]
    FIN["Finance<br/>(Read-Only Spend Exposure)"]
    ADM["Administrator<br/>(Catalog, Policy & Audit)"]
  end

  subgraph Edge["API Gateway & Observability Layer"]
    MW["FastAPI Middleware<br/>X-Correlation-ID + Security Headers<br/>Structured JSON Logs + Secret Redaction"]
    AUTH["Server-Side RBAC Auth<br/>SHA-256 Key Hash + compare_digest<br/>4 Roles / 5 Per-User Principals"]
  end

  subgraph UntrustedAI["Untrusted AI Layer (Optional Draft Only)"]
    LLM["Model Adapters<br/>Offline Regex | Local Ollama | Azure v1"]
    SEC["Defense-in-Depth Guards<br/>Prompt-Injection Flagging<br/>Citation Grounding Gate"]
  end

  subgraph ControlPlane["Deterministic Agentic Control Plane (LangGraph)"]
    INV["Inventory Agent<br/>Shortage Check"]
    SUP["Supplier Agent<br/>Offer Retrieval"]
    FINA["Finance Agent<br/>Exact Integer-Cent Math"]
    POL["Policy Agent<br/>ACL-Filtered RAG"]
    VAL["Validation Gate<br/>PROC-01 · PROC-02 · PROC-03<br/>order_created = false"]
  end

  subgraph DataLayer["Data & Audit Enforcement Layer"]
    TOOLS["Authorized Tool Allow-List<br/>inventory_lookup · supplier_lookup · policy_lookup<br/>(NO PO / Payment / Raw SQL Tools)"]
    DB[("SQLite + Parameterized SQL<br/>Row-Level SKU Filtering<br/>Approved-Only Supplier Filter<br/>Policy Classification ACLs")]
    AUDIT[("Immutable Audit Logs<br/>Operational Decisions<br/>Auth Allow/Deny Events")]
  end

  subgraph CICD["Automated CI/CD Quality & Security Gate"]
    PYTEST["Pytest Suite (82 tests)<br/>Unit · Regression · RBAC · SQLi · Injection"]
    EVAL["Evaluation Harness (22 scenarios)<br/>Expected vs Actual JSON + MD Report"]
    DOCKER["Docker Build<br/>(Blocked on Any Gate Failure)"]
  end

  EMP & BUY & FIN & ADM --> MW --> AUTH
  AUTH --> LLM --> SEC
  AUTH --> INV
  INV -->|Shortage > 0| SUP --> FINA --> POL --> VAL
  INV -->|Sufficient or Unknown| VAL
  VAL -->|Compliant| BUY
  INV & SUP & POL & VAL --> TOOLS --> DB
  AUTH & TOOLS & VAL --> AUDIT
  PYTEST & EVAL --> DOCKER
```

## Design Principles
1. **LLM is strictly untrusted**: It only drafts structured fields (`_OllamaDraft` → Python `Decimal` → exact `int` cents) or summarizes retrieved excerpts. It never executes SQL, calculates money, enforces permissions, or approves purchases.
2. **Defense in depth at three layers**:
   - **API layer**: FastAPI permission dependencies (`require_permission`) + strict Pydantic `extra="forbid"`.
   - **Tool layer**: `app/tools.py` static allow-list (`execute_tool`) with explicit denial logging for unknown/disallowed tools (`create_purchase_order`, `raw_sql`, etc.).
   - **SQL/data layer**: `app/db.py` parameterized SQL `WHERE` clauses enforcing `owner_user_id`, `allowed_skus`, `approved=1`, and policy `classification`.
3. **Human-in-the-loop by construction**: No automatic PO tool exists; `order_created` is strictly `False` on creation, approval, rejection, and finance reporting.
4. **End-to-end traceability**: Every request carries a sanitized `X-Correlation-ID` echoed in headers, structured JSON logs, workflow output, operational `audit`, and `auth_audit`.
5. **Fail-closed gating**: Tool/DB errors return `503`, missing policy gates (`PROC-01`/`PROC-02`/`PROC-03`) block recommendations, hallucinated citations trigger fallback to extractive excerpts, and CI blocks container builds when any test or evaluation scenario fails.

## Request Lifecycle Sequence

```mermaid
sequenceDiagram
  actor Emp as Employee (emp-001)
  participant API as FastAPI + RBAC
  participant Graph as LangGraph Workflow
  participant Tool as Tool Allow-List
  participant DB as SQLite (Data Layer)
  actor Buyer as Buyer (buy-001)

  Emp->>API: POST /api/requests (X-API-Key, X-Correlation-ID)
  API->>DB: Verify SHA-256 key hash → UserPrincipal
  API->>Graph: run(request, principal, correlation_id)
  Graph->>Tool: execute_tool("inventory_lookup", {sku})
  Tool->>DB: SELECT ... WHERE sku=? (SKU allow-list) + log auth_audit
  Graph->>Tool: execute_tool("supplier_lookup", {sku})
  Tool->>DB: SELECT ... WHERE sku=? (approved filter if scoped) + log auth_audit
  Graph->>Graph: Exact int-cent math (unit_cents * shortage)
  Graph->>Tool: execute_tool("policy_lookup", {})
  Tool->>DB: SELECT ... WHERE classification IN (...) + log auth_audit
  Graph->>Graph: Validate PROC-01/02/03 & order_created=false
  API->>DB: Persist pending_approval + audit row
  API-->>Emp: 201 Created (X-Correlation-ID echoed)
  Buyer->>API: POST /api/requests/{id}/decision (approve)
  API->>DB: Verify decision:approve + BEGIN IMMEDIATE transition
  API-->>Buyer: 200 OK (status=approved, order_created=false)
```
