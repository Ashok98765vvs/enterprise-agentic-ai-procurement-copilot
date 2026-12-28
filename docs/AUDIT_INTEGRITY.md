# Tamper-Evident Audit Integrity Design

## Schema (`auth_audit` table)

Every security-relevant decision (authentication, RBAC check, tool allow/deny, JWT issuance, buyer decision, denied deletion) is appended to `auth_audit`:

| Column | Type | Purpose |
|---|---|---|
| `id` | `INTEGER PRIMARY KEY` | Monotonic sequence ID |
| `correlation_id` | `TEXT` | Request trace ID (`X-Correlation-ID`) |
| `user_id` | `TEXT` | Authenticated individual user ID (or `anonymous`) |
| `role` | `TEXT` | Server-verified role (`employee`, `buyer`, `finance`, `admin`, `auditor`, `none`) |
| `agent_name` | `TEXT` | Originating node/agent (`api_gateway`, `inventory_agent`, `supplier_agent`, `policy_agent`, `validation_agent`, `human_approval`, etc.) |
| `tool_name` | `TEXT` | Invoked tool or guard (`inventory_lookup`, `supplier_lookup`, `policy_lookup`, `token_issue`, `audit_delete`, etc.) |
| `action` | `TEXT` | Operation attempted (`tool_execute`, `jwt_issue`, `decision:approve`, `audit:delete`, etc.) |
| `resource` | `TEXT` | Target resource identifier |
| `decision` | `TEXT` | `allow` or `deny` |
| `reason` | `TEXT` | Redacted human-readable reason |
| `timestamp` | `TEXT` | UTC ISO-8601 timestamp |
| `detail` | `TEXT` | Canonical JSON metadata after secret/JWT redaction |
| `prev_hash` | `TEXT` | Previous row's `event_hash` (`"0" * 64` for genesis row) |
| `event_hash` | `TEXT` | `SHA-256(prev_hash + "|" + canonical_json(payload))` |

## Canonical Serialization & Hash Chaining (`app/audit_chain.py`)
1. Sensitive keys (`password`, `jwt`, `token`, `access_token`, `api_key`, `authorization`, `secret`, `key_hash`, `credential`) and JWT-shaped inline strings (`eyJ...`) are redacted **before** hashing and persisting.
2. Canonical JSON uses `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
3. Inserts execute inside `BEGIN IMMEDIATE` so concurrent writers always chain linearly off the latest `event_hash`.

## Append-Only Enforcement
- **API layer**: `DELETE /api/audit/events/{event_id}` and `DELETE /api/admin/security-audit` return **`403 Forbidden`** for **all** roles (including `admin` and `auditor`) and append a `deny` audit event.
- **Database layer**: SQLite triggers `prevent_auth_audit_update` and `prevent_auth_audit_delete` raise `sqlite3.IntegrityError` on any direct SQL `UPDATE` or `DELETE`.

## Integrity Verification & Signed Checkpoints
- **Verify chain:** `GET /api/audit/verify` (requires `audit:verify` — `auditor` or `admin`). Walks every row in ascending `id` order checking genesis hash, `prev_hash` linkage, and recomputed `event_hash`.
- **Export checkpoint:** `GET /api/audit/checkpoint` returns `{valid, total_events, head_hash, generated_at, signed, algorithm, signature}`. When `AUDIT_CHECKPOINT_SECRET` is configured, the checkpoint is signed with **HMAC-SHA256**.

## Limitations Within the Documented Threat Model
- Without `AUDIT_CHECKPOINT_SECRET`, checkpoints are **unsigned** (`signed: false`) and explicitly carry a limitation notice.
- Even with HMAC checkpoints, local SQLite storage cannot prevent an attacker holding **both** host filesystem write access and the signing key from dropping triggers, modifying rows, and recomputing hashes.
- **Production recommendation:** Stream audit events and signed checkpoints continuously to an external append-only WORM store (e.g., AWS S3 Object Lock, Azure Immutable Blob Storage, or SIEM) with asymmetric checkpoint signing keys held in an HSM/KMS.
