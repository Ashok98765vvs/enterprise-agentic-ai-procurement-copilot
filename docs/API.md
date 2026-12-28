# API Documentation

Interactive OpenAPI / Swagger UI is served at `http://127.0.0.1:8000/docs`.

## Authentication & Common Headers

| Header | Required | Description |
|---|---|---|
| `X-API-Key` | Yes (except `/health`, `/`, `/static/*`) | Server-verified demo key mapped to an individual `UserPrincipal` via SHA-256 hash comparison. |
| `X-Correlation-ID` | Optional | Caller trace ID (`^[A-Za-z0-9._-]{8,64}$`). Sanitized or auto-generated as UUID4 and echoed on every response. |

Client headers such as `X-Role`, `X-User-Id`, or `X-Is-Admin` are **ignored**.

Standard security headers returned on all responses:
- `X-Correlation-ID`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`

Error responses for auth/authorization/internal failures return JSON with `detail`, and authorization/unhandled errors also include `error_code` and `correlation_id`.

## Public & Shared Endpoints

| Method | Path | Allowed Roles | Description |
|---|---|---|---|
| `GET` | `/health` | Public | DB readiness, active model mode, RBAC mode, `auto_po_execution: false`. |
| `GET` | `/api/me` | All authenticated | Returns caller's server-resolved `UserPrincipal` and `authorized_tools` (never returns secrets). |
| `GET` | `/api/products` | All authenticated | Returns inventory rows filtered at SQL layer by `allowed_skus`. |
| `POST` | `/api/interpret` | `employee`, `buyer` | Parses NL text into untrusted Pydantic draft (`review_required: true`, `security_flags`, telemetry). |
| `POST` | `/api/requests` | `employee`, `buyer` | Runs deterministic LangGraph workflow; rejects unauthorized SKUs with `403`. Always sets `order_created: false`. |
| `GET` | `/api/requests` | All authenticated | Lists requests filtered at SQL layer (`owner_user_id` for Employee/Admin; all for Buyer/Finance). |
| `GET` | `/api/requests/{rid}` | All authenticated | Reads single request (SQL-enforced ownership; unauthorized returns `404` and logs `auth_audit`). |
| `POST` | `/api/requests/{rid}/decision` | `buyer` only | Transactional `approve`/`reject` of `pending_approval` request (`409` if non-pending). `order_created: false`. |
| `POST` | `/api/policy` | All authenticated | ACL-filtered sparse retrieval + optional grounded AI summary (`hallucination_blocked`, `security_flags`). |

## Finance Oversight Endpoints (`finance` role only — Read-Only)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/finance/summary` | Exact integer-cent `pending_exposure_cents`, `approved_value_cents`, `rejected_value_cents`, supplier exposure, and `orders_automatically_created: 0`. |
| `GET` | `/api/finance/suppliers` | Full supplier pricing & approval catalog for cost oversight. |
| `GET` | `/api/finance/requests` | All procurement requests (read-only). |
| `GET` | `/api/finance/audit` | Recommendation and approval/rejection audit log. |
| `GET` | `/api/finance/export/requests` | CSV export of procurement requests with integer-cent amounts. |

## Administrator Endpoints (`admin` role only)

| Method | Path | Description |
|---|---|---|
| `GET/POST/PUT/DELETE` | `/api/admin/products` (`/{sku}`) | Product/inventory CRUD (delete blocked with `409` if referenced by suppliers). |
| `GET/POST/PUT/DELETE` | `/api/admin/suppliers` (`/{sku}/{supplier}`) | Supplier offer CRUD. |
| `GET/POST/PUT/DELETE` | `/api/admin/policies` (`/{policy_id}`) | Policy CRUD with `classification` (`public`, `procurement`, `finance`, `internal`) and automatic RAG refresh. |
| `POST` | `/api/admin/rag/refresh` | Manually rebuild sparse-vector retrieval cache from SQLite. |
| `GET` | `/api/admin/export/inventory` | Export inventory CSV. |
| `GET` | `/api/admin/export/suppliers` | Export suppliers CSV. |
| `POST` | `/api/admin/import/inventory` | Atomic CSV import (`mode`: `skip` or `upsert`). |
| `POST` | `/api/admin/import/suppliers` | Atomic CSV import (`mode`: `skip` or `upsert`). |
| `GET` | `/api/admin/audit` | Operational admin mutation audit log (`?limit=1..500`). |
| `GET` | `/api/admin/security-audit` | Authorization & tool-execution allow/deny log (`?limit=1..500&decision=allow\|deny&user_id=...`). |
| `GET` | `/api/admin/users` | Public per-user RBAC directory (never exposes `key_hash`). |

## Example Requests

```bash
# Check caller identity and authorized tools
curl -s http://127.0.0.1:8000/api/me -H 'X-API-Key: demo-employee-2'

# Scoped employee blocked from V001 (403)
curl -i -X POST http://127.0.0.1:8000/api/requests \
  -H 'Content-Type: application/json' -H 'X-API-Key: demo-employee-2' \
  -H 'X-Correlation-ID: demo-trace-0001' \
  -d '{"sku":"V001","quantity":500,"budget_cents":2500000,"deadline_days":7}'

# Finance read-only exposure summary
curl -s http://127.0.0.1:8000/api/finance/summary -H 'X-API-Key: demo-finance'

# Admin security audit denials
curl -s 'http://127.0.0.1:8000/api/admin/security-audit?decision=deny' -H 'X-API-Key: demo-admin'
```
