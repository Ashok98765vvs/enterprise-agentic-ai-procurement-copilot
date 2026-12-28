# Authorization Matrix — Enterprise AI Security v2.0

All permissions are enforced **outside the LLM** across three independent layers:
1. FastAPI dependency (`require_scope`)
2. Tool-execution allowlist (`app/tools.py`)
3. Parameterized SQL `WHERE` clauses (`app/db.py`)

## Role & Identity Directory (Synthetic Demo Users)

| User ID | Name | Role | Department | SKU Scope | Unapproved Suppliers |
|---|---|---|---|---|---|
| `emp-001` | Alice Operations | `employee` | `operations` | `*` (baseline demo) | Visible in evaluation |
| `emp-002` | Bob Safety | `employee` | `safety` | `P001, S001` only | **Hidden at SQL layer** |
| `buy-001` | Carol Procurement | `buyer` | `procurement` | `*` | Visible |
| `fin-001` | David Finance | `finance` | `finance` | `*` | Visible |
| `adm-001` | Eve Admin | `admin` | `platform` | `*` | Visible |
| `aud-001` | Fiona Auditor | `auditor` | `internal-audit` | `*` | Visible |

## Permission Matrix (Deny by Default)

| Scope / Capability | `employee` | `buyer` | `finance` | `admin` | `auditor` |
|---|---|---|---|---|---|
| `inventory:read` (SKU-scoped) | ✅ | ✅ | ✅ | ✅ | ✅ |
| `inventory:read_all` | ❌ | ✅ | ✅ | ✅ | ✅ |
| `inventory:write` (CRUD / CSV) | ❌ | ❌ | ❌ | ✅ | ❌ |
| `supplier:read` (SKU & approval scoped) | ✅ | ✅ | ✅ | ✅ | ✅ |
| `supplier:read_all` | ❌ | ✅ | ✅ | ✅ | ✅ |
| `supplier:write` (CRUD / CSV) | ❌ | ❌ | ❌ | ✅ | ❌ |
| `policy:read` (classification ACL) | `public` | `public`, `procurement` | `public`, `finance` | all 4 | all 4 |
| `policy:write` (CRUD / RAG refresh) | ❌ | ❌ | ❌ | ✅ | ❌ |
| `request:create` (authorized SKUs) | ✅ | ✅ | ❌ | ❌ | ❌ |
| `request:read_own` | ✅ | ✅ | ✅ | ✅ | ❌ |
| `request:read_all` | ❌ | ✅ | ✅ | ❌ | ✅ (read-only) |
| `decision:approve` (human approve/reject) | ❌ | ✅ (`order_created: false`) | ❌ | ❌ (SoD) | ❌ (SoD) |
| `finance:read` (`/api/finance/*`) | ❌ | ❌ | ✅ (read-only) | ❌ | ❌ |
| `audit:read_finance` | ❌ | ❌ | ✅ | ❌ | ❌ |
| `audit:read_all` (`/api/audit/events`) | ❌ | ❌ | ❌ | ✅ | ✅ |
| `audit:verify` (`/api/audit/verify`, `/checkpoint`) | ❌ | ❌ | ❌ | ✅ | ✅ |
| `audit:delete` | ❌ | ❌ | ❌ | ❌ | ❌ |
| `user:read` (`/api/admin/users`, no hashes) | ❌ | ❌ | ❌ | ✅ | ❌ |
| Automatic Purchase Order execution | ❌ | ❌ | ❌ | ❌ | ❌ |

## Authorized Tool Registry (`app/tools.py`)

| Tool Name | Required Scope | Argument Schema | Allowed Roles |
|---|---|---|---|
| `inventory_lookup` | `inventory:read` + SKU allowlist | `InventoryLookupArgs` (`extra="forbid"`) | All 5 (SQL-scoped) |
| `supplier_lookup` | `supplier:read` + SKU/approved filter | `SupplierLookupArgs` (`extra="forbid"`) | All 5 (SQL-scoped) |
| `policy_lookup` | `policy:read` + classification ACL | `PolicyLookupArgs` (`extra="forbid"`) | All 5 (SQL-scoped) |
| `create_purchase_order` / `raw_sql` / `send_payment` | **Not registered** | — | **Denied & logged** |
