# Security Architecture & Threat Model

> This is a portfolio/training application using synthetic data and demo API keys. Do not expose default keys to the public internet or store sensitive enterprise data without completing the production hardening items listed below.

## 1. RBAC Permission Matrix (Server-Side Enforced)

| Capability | `employee` | `buyer` | `finance` | `admin` |
|---|---|---|---|---|
| Read inventory (`inventory:read`) | Scoped by `allowed_skus` | All (`*`) | All (`*`) | All (`*`) |
| Read suppliers (`supplier:read`) | Scoped by SKU & `approved` flag | All (`*`) | All (`*`) | All (`*`) |
| Create request (`request:create`) | Yes (authorized SKUs only) | Yes | No (`403`) | No (`403`) |
| Read requests | Own (`owner_user_id=?`) | All | All | Own |
| Approve / reject (`decision:approve`) | No (`403`) | **Yes (`order_created: false`)** | No (`403`) | **No (`403`, SoD)** |
| Finance summaries/exports (`finance:read`) | No (`403`) | No (`403`) | **Yes (read-only)** | No (`403`) |
| Catalog / supplier / policy CRUD | No (`403`) | No (`403`) | No (`403`) | **Yes** |
| Operational & security audit logs | No (`403`) | No (`403`) | Financial subset only | **Full (`auth_audit` + `audit`)** |
| User directory (`user:read`) | No (`403`) | No (`403`) | No (`403`) | Yes (no `key_hash`) |
| Policy classifications visible | `public` | `public`, `procurement` | `public`, `finance` | `public`, `procurement`, `finance`, `internal` |
| Automatic PO execution | **Forbidden** | **Forbidden** | **Forbidden** | **Forbidden** |

## 2. Enforcement Layers (Never Relies on the LLM)
1. **Authentication (`app/auth.py`)**: API keys are stored in SQLite `users.key_hash` as domain-separated SHA-256 hashes and verified with `secrets.compare_digest`. Duplicate configured keys raise `ConfigurationError` (HTTP `500`) to prevent silent role shadowing.
2. **API Layer (`app/main.py`)**: Every route declares an explicit `require_permission(...)` dependency. Client-supplied `X-Role`, `X-User-Id`, or `X-Is-Admin` headers are ignored. Pydantic models enforce `ConfigDict(extra="forbid")` and strict types.
3. **Tool-Execution Layer (`app/tools.py`)**: All agent data lookups route through `execute_tool()` against a static allow-list (`inventory_lookup`, `supplier_lookup`, `policy_lookup`). Disallowed tools (e.g., `create_purchase_order`, `raw_sql`, `send_payment`) raise `UnauthorizedToolError` and are recorded in `auth_audit`.
4. **SQL / Data Layer (`app/db.py`)**:
   - 100% parameterized SQLite queries (`?` placeholders); zero string-interpolated user values.
   - Row-level `WHERE` clauses filter `sku IN (...)`, `approved=1`, `owner_user_id=?`, and `classification IN (...)` **inside SQL** before rows leave the DB.
   - `PRAGMA foreign_keys = ON` and `BEGIN IMMEDIATE` transactions for approval state changes and atomic CSV imports.
5. **RAG Layer (`app/rag.py`)**: Re-checks caller's allowed policy classifications before returning excerpts so restricted policies cannot leak into answers or LLM prompts.

## 3. Threat Mitigations

| Threat | Mitigation Implemented | Verified By |
|---|---|---|
| Unauthorized data access | SQL row-level SKU, approved-supplier, owner, and policy classification filters | `tests/test_security.py` |
| SQL injection | Parameterized SQLite queries + strict Pydantic regex (`SKU`, `policy_id`) | `test_sql_injection_*` |
| Privilege escalation | Server-side key hash verification, ignored spoofed headers, `extra="forbid"`, SoD | `test_privilege_escalation_*`, `test_admin_auth_and_separation_of_duties` |
| Unauthorized tool calls | Static allow-list in `app/tools.py`; no PO/SQL/payment tools exist | `test_unauthorized_tool_calls_blocked_and_audited` |
| Prompt injection | Architectural isolation (LLM has no tools/authority) + regex flag telemetry (`security_flags`) | `test_prompt_injection_flagged_and_never_bypasses_controls` |
| Hallucinated citations | `verify_grounded_citations()` rejects any `[POLICY-ID]` not in supplied sources | `test_hallucinated_*` |
| Floating-point rounding errors | Pure Python `int` cents + `Decimal` USD conversion + `assert_exact_integer_cents()` | `tests/test_evaluation_regression.py` |
| Automatic PO execution | No PO tool + `order_created: False` invariant asserted on save/return/decision | `test_exact_integer_cents_and_no_auto_po_invariants` |
| Secret leakage in logs / API | `redact_sensitive()` in `JsonFormatter`; `list_users_public()` excludes `key_hash` | `test_structured_json_logging_redacts_secrets`, `test_admin_users_endpoint_never_leaks_key_hash` |
| Policy gate tampering | Deleting `PROC-01`, `PROC-02`, or `PROC-03` forces `blocked` status | `evaluation/cases.json` |

## 4. Audit Logging
- **`audit`**: Operational lifecycle events (`recommendation_created`, `approved`, `rejected`, catalog/policy CRUD, CSV imports) storing `user_id`, `role`, `correlation_id`, `timestamp`, and JSON `detail`.
- **`auth_audit`**: Security events (`authenticate`, permission denials, `tool_execute` allow/deny, unauthorized request lookups) storing `correlation_id`, `user_id`, `role`, `action`, `resource`, `decision`, `reason`, and `timestamp`.

## 5. Known Limitations & Remaining Production Gaps
- Static API keys (SHA-256) are a local demo mechanism — replace with **Entra ID / OIDC JWTs**, per-user MFA, and key rotation.
- SQLite is single-node — replace with **managed PostgreSQL** with native RLS, encrypted backups, and formal schema migrations.
- `auth_audit` is append-only by convention — production requires tamper-evident/WORM log shipping to a SIEM.
- Pattern-based prompt-injection detection is telemetry only — rely primarily on architectural boundaries and add dedicated adversarial red-team testing.
- No rate limiting, CSRF protection (for browser cookies), TLS termination, or live cloud secret manager is configured in the local demo.
