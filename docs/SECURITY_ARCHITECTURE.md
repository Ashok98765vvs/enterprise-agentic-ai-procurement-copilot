# Security Architecture — Enterprise AI Security v2.0

> Independent personal portfolio project using synthetic data only. Not deployed to production and not enterprise-certified.

## Defense-in-Depth Architecture Diagram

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
    GATE_OUT["Citation Grounding + Unsafe Directive Gate<br/>Rejects fabricated [POLICY-ID] & approval bypass"]
  end

  subgraph ControlPlane["Trust Boundary 4: Deterministic LangGraph Control Plane"]
    INV["inventory_agent"]
    SUP["supplier_agent"]
    FIN["finance_agent<br/>(Exact Python int cents)"]
    POL["policy_agent"]
    VAL["validation_agent<br/>PROC-01 · PROC-02 · PROC-03<br/>order_created = False"]
  end

  subgraph DataBoundary["Trust Boundary 5: Zero-Trust Tool & Data Layer"]
    TOOLS["Tool Allow-List (app/tools.py)<br/>inventory_lookup · supplier_lookup · policy_lookup<br/>Strict Pydantic Args · Monotonic Scope Intersection<br/>Output Sanitization (strips override keys)"]
    SQL[("SQLite Parameterized SQL<br/>owner_user_id · allowed_skus · approved=1<br/>policy classification ACLs")]
    AUDIT[("auth_audit (Append-Only)<br/>SHA-256 Hash Chain · SQLite Triggers<br/>Redacted Secrets · Signed Checkpoint")]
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
  AUDIT --> AUDITOR["Auditor Verification<br/>/api/audit/verify & /checkpoint"]
```

## Key Security Architecture Decisions

| Decision | Rationale | Implementation |
|---|---|---|
| **RFC 7519 HS256 JWT (stdlib)** | Zero extra attack surface, offline-first, strict `alg` allowlist preventing `alg: none` & confusion attacks | [jwt_utils.py](file:///Users/ak/Desktop/AI_JOB_Engine/procurement-copilot/app/jwt_utils.py) |
| **Fail-closed production mode** | Rejects missing/short `<32` char `JWT_SECRET` and default `demo-*` keys when `APP_ENV=production` | `jwt_secret()`, `validate_distinct_keys()` |
| **Immutable `SecurityContext`** | Prevents in-memory mutation or LLM/tool-induced scope expansion; monotonic intersection across chained tools | [security_context.py](file:///Users/ak/Desktop/AI_JOB_Engine/procurement-copilot/app/security_context.py), [tools.py](file:///Users/ak/Desktop/AI_JOB_Engine/procurement-copilot/app/tools.py) |
| **Separate `Auditor` role** | Enables independent verification of operational & hash-chained audit logs with zero write/approval authority | [auth.py](file:///Users/ak/Desktop/AI_JOB_Engine/procurement-copilot/app/auth.py) |
| **Three-layer authorization** | Enforced independently at API gateway, tool allow-list, and parameterized SQL `WHERE` clauses — never by the LLM | [main.py](file:///Users/ak/Desktop/AI_JOB_Engine/procurement-copilot/app/main.py), [tools.py](file:///Users/ak/Desktop/AI_JOB_Engine/procurement-copilot/app/tools.py), [db.py](file:///Users/ak/Desktop/AI_JOB_Engine/procurement-copilot/app/db.py) |
| **SHA-256 hash-chained `auth_audit`** | Detects row tampering, deletion, or reordering inside SQLite with append-only triggers and portable HMAC checkpoints | [audit_chain.py](file:///Users/ak/Desktop/AI_JOB_Engine/procurement-copilot/app/audit_chain.py) |
| **RAG indirect-injection quarantine** | Separates untrusted retrieved documents from system prompts and excludes flagged documents from LLM summarization | [security.py](file:///Users/ak/Desktop/AI_JOB_Engine/procurement-copilot/app/security.py), [rag.py](file:///Users/ak/Desktop/AI_JOB_Engine/procurement-copilot/app/rag.py), [llm.py](file:///Users/ak/Desktop/AI_JOB_Engine/procurement-copilot/app/llm.py) |
| **No PO creation tool** | Architectural guarantee that no prompt, model hallucination, or bug can execute a purchase order | `AUTHORIZED_TOOLS`, `order_created: False` |

## Implemented vs Future Enterprise Recommendations

- **Implemented locally (v2.0):** HS256 JWT validation, production fail-closed config, 5-role RBAC (including `auditor`), immutable `SecurityContext`, monotonic tool-chain scope intersection, strict tool schemas, output sanitization, SQL-layer row/ACL filters, SHA-256 hash-chained append-only audit log with triggers & optional HMAC checkpoints, indirect RAG injection quarantine, citation/directive output gate, hardened Dockerfile, DevSecOps CI workflow template, and 96 automated pytest tests.
- **Future enterprise production items (not implemented):** Asymmetric RS256/ES256 JWKS via Microsoft Entra ID / OIDC, MFA & token revocation lists, managed PostgreSQL with native Row-Level Security, external WORM/SIEM shipping of signed checkpoints, Vault/KMS secret rotation, OpenTelemetry tracing & alerting, TLS termination, rate limiting, and formal external penetration testing / SOC2 audit.
