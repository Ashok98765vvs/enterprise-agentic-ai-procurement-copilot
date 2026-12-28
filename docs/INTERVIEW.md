# Technical Panel & Security Interview Guide (v2.0)

> Independent personal portfolio project using synthetic data. Never claim employer affiliation, production deployment, or enterprise security certification.

## 60-Second Architecture Pitch
"I built an offline-first Enterprise Agentic AI Procurement Copilot in Python, FastAPI, LangGraph, and SQLite, and upgraded it to Version 2.0 with enterprise-inspired security controls. Authentication uses strict HS256 JWT tokens and five server-side roles—Employee, Buyer, Finance, Administrator, and Auditor. Every LangGraph node propagates an immutable `SecurityContext` whose scopes can only narrow across chained tool calls, never widen. Financial calculations stay in exact integer cents, policy documents are scanned and quarantined for indirect prompt injection before reaching an optional LLM, buyer approval is mandatory with zero automatic PO creation, and every security and tool decision lands in a SHA-256 hash-chained append-only audit log verifiable by the Auditor role."

## Security Questions Mapped to Actual Code

| Interview Question | File | Concise Answer |
|---|---|---|
| How do you authenticate users without trusting headers? | `app/jwt_utils.py`, `app/main.py` | Short-lived HS256 JWTs with strict `alg` allowlist (rejects `alg: none`), constant-time HMAC verification, `exp`/`nbf`/`iat`/`iss`/`aud` checks, and server-side DB role cross-checking. Spoofed `X-Role`/`X-User-Id` headers are ignored. |
| Why `APP_ENV=production` fail-closed checks? | `app/jwt_utils.py`, `app/auth.py` | Prevents shipping with default credentials: startup raises `ConfigurationError` if `JWT_SECRET` is missing/under 32 chars/placeholder or if any `demo-*` key is configured. |
| How do you stop chained agents/tools from escalating privileges? | `app/security_context.py`, `app/tools.py` | `SecurityContext` is a frozen dataclass with `frozenset` scopes. `execute_tool()` tracks `_active_chain_scopes` and takes the monotonic **intersection** on every nested call—so even if a child tries passing an admin context, it can't widen scopes. |
| How do you handle indirect prompt injection in RAG? | `app/security.py`, `app/rag.py`, `app/llm.py` | Retrieved docs are scanned and quarantined before reaching the LLM, wrapped in `<untrusted_data>` with escaped closing tags, and never allowed to alter policy gates, tool scopes, or buyer approval. |
| How do you prove audit logs weren't tampered with? | `app/audit_chain.py`, `app/db.py` | Every `auth_audit` row chains `SHA-256(prev_hash \| canonical_json(event))` inside `BEGIN IMMEDIATE`, protected by SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers and `403` API deletion guards. `GET /api/audit/verify` detects any altered/deleted row, and `/checkpoint` emits an optional HMAC-signed checkpoint. |
| What's the limitation of your audit chain? | `docs/AUDIT_INTEGRITY.md` | Local SQLite can't stop a root attacker who steals both the DB and checkpoint key. In production I'd stream signed checkpoints continuously to external WORM storage / SIEM with HSM-backed asymmetric signing. |
| How do you prevent automatic purchase orders? | `app/tools.py`, `app/graph.py` | No PO-creation tool exists in `AUTHORIZED_TOOLS`. Deterministic validation and approval always enforce `order_created: False`. |
| Why regex + architecture instead of regex alone? | `app/security.py` | Regex injection detection catches obvious attacks for telemetry and RAG quarantine, but paraphrased attacks can bypass regex. Real enforcement sits outside the LLM in RBAC, tool allowlists, SQL `WHERE` filters, strict Pydantic schemas, and mandatory buyer approval. |
| What did you catch while testing v2.0? | `docs/SECURITY_TEST_REPORT.md` | A regex gap on `"Ignore all previous instructions"` (chained modifiers) and a combined hallucination + unsafe-directive warning path—both fixed and regression-tested. |
| How does DevSecOps CI gate deployments? | `.github/workflows/ci.yml` | Container builds are gated on unit/regression, security v1+v2, Bandit SAST, `pip-audit`, secret scanning, and the 22-scenario AI evaluation report gate. |

## Be Transparent About Limitations
- HS256 JWTs use a shared secret (production target: RS256/ES256 JWKS from Entra ID / OIDC).
- Single-node SQLite (production target: managed PostgreSQL with native RLS).
- Static scans (`bandit`, `pip-audit`) are wired into CI but were not executed inside this offline sandbox.
- Synthetic demo data only—no live ERP, real vendor pricing, or enterprise certification.
