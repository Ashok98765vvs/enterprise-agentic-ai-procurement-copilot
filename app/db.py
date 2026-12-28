"""Parameterized SQLite persistence with data-layer RBAC and audit logging."""
import csv
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from app.audit_chain import (
    GENESIS_HASH,
    compute_event_hash,
    redact_audit_value,
    sign_checkpoint,
    verify_chain,
)
from app.auth import (
    AUDIT_READ_ALL,
    AUDIT_READ_FINANCE,
    AUDIT_VERIFY,
    DECISION_APPROVE,
    FINANCE_READ,
    INVENTORY_READ,
    POLICY_READ,
    REQUEST_READ_ALL,
    SUPPLIER_READ,
    VALID_POLICY_CLASSIFICATIONS,
    AuthorizationError,
    UserPrincipal,
    default_seed_users,
    legacy_role_to_user_id,
)
from app.logging_utils import current_correlation_id
from app.security import assert_no_auto_purchase_order

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"


def db_path() -> Path:
    return Path(os.getenv("DB_PATH", str(ROOT / "runtime" / "copilot.db")))


@contextmanager
def connect():
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 10000")
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def _table_columns(c: sqlite3.Connection, table: str) -> set[str]:
    # Table names are strictly internal static literals.
    return {r[1] for r in c.execute(f"PRAGMA table_info({table})").fetchall()}


def _migrate(c: sqlite3.Connection) -> None:
    """Apply safe, idempotent, non-destructive column migrations for existing DBs."""
    req_cols = _table_columns(c, "requests")
    if "owner_user_id" not in req_cols:
        c.execute("ALTER TABLE requests ADD COLUMN owner_user_id TEXT")
        for role_name in ("employee", "buyer", "finance", "admin"):
            c.execute(
                "UPDATE requests SET owner_user_id=? WHERE owner=? AND (owner_user_id IS NULL OR owner_user_id='')",
                (legacy_role_to_user_id(role_name), role_name),
            )
    if "correlation_id" not in req_cols:
        c.execute("ALTER TABLE requests ADD COLUMN correlation_id TEXT")
    if "created_at" not in req_cols:
        c.execute("ALTER TABLE requests ADD COLUMN created_at TEXT")

    pol_cols = _table_columns(c, "policies")
    if "classification" not in pol_cols:
        c.execute(
            "ALTER TABLE policies ADD COLUMN classification TEXT NOT NULL DEFAULT 'public'"
        )

    aud_cols = _table_columns(c, "audit")
    if "user_id" not in aud_cols:
        c.execute("ALTER TABLE audit ADD COLUMN user_id TEXT")
    if "role" not in aud_cols:
        c.execute("ALTER TABLE audit ADD COLUMN role TEXT")
    if "correlation_id" not in aud_cols:
        c.execute("ALTER TABLE audit ADD COLUMN correlation_id TEXT")

    auth_aud_cols = _table_columns(c, "auth_audit")
    if "agent_name" not in auth_aud_cols:
        c.execute("ALTER TABLE auth_audit ADD COLUMN agent_name TEXT NOT NULL DEFAULT ''")
    if "tool_name" not in auth_aud_cols:
        c.execute("ALTER TABLE auth_audit ADD COLUMN tool_name TEXT NOT NULL DEFAULT ''")
    if "prev_hash" not in auth_aud_cols:
        c.execute("ALTER TABLE auth_audit ADD COLUMN prev_hash TEXT")
    if "event_hash" not in auth_aud_cols:
        c.execute("ALTER TABLE auth_audit ADD COLUMN event_hash TEXT")

    # Backfill hash chain on any legacy unhashed auth_audit rows before enabling triggers.
    unhashed = c.execute(
        "SELECT COUNT(*) FROM auth_audit WHERE prev_hash IS NULL OR event_hash IS NULL"
    ).fetchone()[0]
    if unhashed > 0:
        c.execute("DROP TRIGGER IF EXISTS prevent_auth_audit_update")
        rows = [
            dict(r)
            for r in c.execute("SELECT * FROM auth_audit ORDER BY id ASC").fetchall()
        ]
        prev = GENESIS_HASH
        for row in rows:
            ev_hash = compute_event_hash(prev, row)
            c.execute(
                "UPDATE auth_audit SET prev_hash=?, event_hash=? WHERE id=?",
                (prev, ev_hash, row["id"]),
            )
            prev = ev_hash

    # Enforce append-only semantics inside SQLite (defense against accidental/unauthorized mutation).
    c.executescript(
        """
        CREATE TRIGGER IF NOT EXISTS prevent_auth_audit_update
        BEFORE UPDATE ON auth_audit
        BEGIN
            SELECT RAISE(ABORT, 'auth_audit is append-only: updates are forbidden');
        END;
        CREATE TRIGGER IF NOT EXISTS prevent_auth_audit_delete
        BEFORE DELETE ON auth_audit
        BEGIN
            SELECT RAISE(ABORT, 'auth_audit is append-only: deletions are forbidden');
        END;
        """
    )


def init() -> None:
    with connect() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS inventory(
                sku TEXT PRIMARY KEY,
                name TEXT,
                stock INTEGER
            );
            CREATE TABLE IF NOT EXISTS suppliers(
                sku TEXT,
                supplier TEXT,
                unit_cents INTEGER,
                lead_days INTEGER,
                capacity INTEGER,
                approved INTEGER,
                PRIMARY KEY(sku, supplier)
            );
            CREATE TABLE IF NOT EXISTS policies(
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                text TEXT NOT NULL,
                classification TEXT NOT NULL DEFAULT 'public'
            );
            CREATE TABLE IF NOT EXISTS requests(
                id TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                status TEXT NOT NULL,
                payload TEXT NOT NULL,
                owner_user_id TEXT,
                correlation_id TEXT,
                created_at TEXT
            );
            CREATE TABLE IF NOT EXISTS audit(
                id INTEGER PRIMARY KEY,
                request_id TEXT,
                actor TEXT,
                event TEXT,
                timestamp TEXT,
                detail TEXT,
                user_id TEXT,
                role TEXT,
                correlation_id TEXT
            );
            CREATE TABLE IF NOT EXISTS users(
                user_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                role TEXT NOT NULL,
                department TEXT NOT NULL,
                key_hash TEXT NOT NULL,
                allowed_skus TEXT,
                can_view_unapproved INTEGER NOT NULL DEFAULT 1,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth_audit(
                id INTEGER PRIMARY KEY,
                correlation_id TEXT,
                user_id TEXT,
                role TEXT,
                agent_name TEXT NOT NULL DEFAULT '',
                tool_name TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                detail TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_auth_audit_ts ON auth_audit(id DESC);
            CREATE INDEX IF NOT EXISTS idx_auth_audit_user ON auth_audit(user_id);
            """
        )
        _migrate(c)
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_requests_owner_user ON requests(owner_user_id)"
        )

        for filename, sql in [
            (
                "inventory.csv",
                "INSERT OR IGNORE INTO inventory(sku, name, stock) VALUES(:sku,:name,:stock)",
            ),
            (
                "suppliers.csv",
                "INSERT OR IGNORE INTO suppliers(sku, supplier, unit_cents, lead_days, capacity, approved) VALUES(:sku,:supplier,:unit_cents,:lead_days,:capacity,:approved)",
            ),
        ]:
            with (DATA / filename).open() as f:
                c.executemany(sql, csv.DictReader(f))

        policies = json.loads((DATA / "policies.json").read_text())
        for p in policies:
            c.execute(
                "INSERT OR IGNORE INTO policies(id, title, text, classification) VALUES(?,?,?,?)",
                (p["id"], p["title"], p["text"], p.get("classification", "public")),
            )

        now = datetime.now(timezone.utc).isoformat()
        for user in default_seed_users():
            c.execute(
                """
                INSERT INTO users(
                    user_id, display_name, role, department, key_hash,
                    allowed_skus, can_view_unapproved, active, created_at
                ) VALUES(?,?,?,?,?,?,?,?,?)
                ON CONFLICT(user_id) DO UPDATE SET
                    display_name=excluded.display_name,
                    role=excluded.role,
                    department=excluded.department,
                    key_hash=excluded.key_hash,
                    allowed_skus=excluded.allowed_skus,
                    can_view_unapproved=excluded.can_view_unapproved,
                    active=excluded.active
                """,
                (
                    user["user_id"],
                    user["display_name"],
                    user["role"],
                    user["department"],
                    user["key_hash"],
                    user["allowed_skus"],
                    user["can_view_unapproved"],
                    user["active"],
                    now,
                ),
            )


def _placeholders(count: int) -> str:
    return ",".join("?" for _ in range(count))


# --- User directory (server-side auth lookup vs safe public listing) ---


def auth_users() -> list[dict]:
    """Internal auth lookup returning hashed credentials (never return via API)."""
    with connect() as c:
        return [
            dict(r)
            for r in c.execute(
                """
                SELECT user_id, display_name, role, department, key_hash,
                       allowed_skus, can_view_unapproved, active
                FROM users
                ORDER BY user_id
                """
            )
        ]


def list_users_public() -> list[dict]:
    """Return user directory WITHOUT key_hash or secrets."""
    with connect() as c:
        rows = []
        for r in c.execute(
            """
            SELECT user_id, display_name, role, department, allowed_skus,
                   can_view_unapproved, active, created_at
            FROM users
            ORDER BY role, user_id
            """
        ):
            item = dict(r)
            item["can_view_unapproved"] = bool(item["can_view_unapproved"])
            item["active"] = bool(item["active"])
            item["allowed_skus"] = (
                [s.strip() for s in item["allowed_skus"].split(",") if s.strip()]
                if item["allowed_skus"]
                else ["*"]
            )
            rows.append(item)
        return rows


# --- Authorization audit log ---


def record_auth_audit(
    *,
    correlation_id: str | None,
    user_id: str | None,
    role: str | None,
    action: str,
    resource: str,
    decision: str,
    reason: str,
    detail: dict | None = None,
    agent_name: str = "",
    tool_name: str = "",
) -> dict:
    """Persist a redacted, SHA-256 hash-chained append-only authorization audit event."""
    safe_detail = json.dumps(redact_audit_value(detail or {}), sort_keys=True)
    safe_reason = str(redact_audit_value(reason))
    event_data = {
        "correlation_id": correlation_id or current_correlation_id(),
        "user_id": user_id or "anonymous",
        "role": role or "none",
        "agent_name": agent_name or "",
        "tool_name": tool_name or "",
        "action": action,
        "resource": resource,
        "decision": decision,
        "reason": safe_reason,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "detail": safe_detail,
    }
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        last = c.execute(
            "SELECT event_hash FROM auth_audit ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = last["event_hash"] if last and last["event_hash"] else GENESIS_HASH
        event_hash = compute_event_hash(prev_hash, event_data)
        cur = c.execute(
            """
            INSERT INTO auth_audit(
                correlation_id, user_id, role, agent_name, tool_name,
                action, resource, decision, reason, timestamp, detail,
                prev_hash, event_hash
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                event_data["correlation_id"],
                event_data["user_id"],
                event_data["role"],
                event_data["agent_name"],
                event_data["tool_name"],
                event_data["action"],
                event_data["resource"],
                event_data["decision"],
                event_data["reason"],
                event_data["timestamp"],
                event_data["detail"],
                prev_hash,
                event_hash,
            ),
        )
        return {"id": cur.lastrowid, "prev_hash": prev_hash, "event_hash": event_hash}


def verify_auth_audit_chain(principal: UserPrincipal | None = None) -> dict:
    """Verify full SHA-256 hash chain integrity across auth_audit."""
    if principal is not None:
        principal.require_permission(AUDIT_VERIFY, "audit:verify")
    with connect() as c:
        rows = [
            dict(r)
            for r in c.execute(
                """
                SELECT id, correlation_id, user_id, role, agent_name, tool_name,
                       action, resource, decision, reason, timestamp, detail,
                       prev_hash, event_hash
                FROM auth_audit
                ORDER BY id ASC
                """
            )
        ]
    return verify_chain(rows)


def export_audit_checkpoint(principal: UserPrincipal) -> dict:
    """Verify chain and produce a portable (optionally HMAC-signed) checkpoint."""
    verification = verify_auth_audit_chain(principal=principal)
    return sign_checkpoint(verification)


def query_auth_audit(
    limit: int = 100,
    *,
    principal: UserPrincipal | None = None,
    decision: str | None = None,
    user_id: str | None = None,
) -> list[dict]:
    """Query authorization audit events with SQL-enforced RBAC filters."""
    clauses: list[str] = []
    params: list = []
    if principal is not None:
        if not principal.has_permission(AUDIT_READ_ALL):
            if principal.has_permission(AUDIT_READ_FINANCE):
                clauses.append(
                    "(role IN ('finance', 'buyer') OR action LIKE 'finance%' OR resource LIKE 'tool:%')"
                )
            else:
                raise AuthorizationError(
                    f"Role '{principal.role}' is not authorized to read authorization audit logs"
                )
    if decision:
        clauses.append("decision=?")
        params.append(decision)
    if user_id:
        clauses.append("user_id=?")
        params.append(user_id)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min(int(limit), 500)))
    with connect() as c:
        return [
            dict(r)
            for r in c.execute(
                f"""
                SELECT id, correlation_id, user_id, role, agent_name, tool_name,
                       action, resource, decision, reason, timestamp, detail,
                       prev_hash, event_hash
                FROM auth_audit
                {where}
                ORDER BY id DESC
                LIMIT ?
                """,
                tuple(params),
            )
        ]


# --- Data-layer RBAC-enforced catalog queries ---


def inventory(sku: str, principal: UserPrincipal | None = None) -> dict | None:
    if principal is not None:
        principal.require_permission(INVENTORY_READ, f"inventory:{sku}")
        if principal.allowed_skus is not None:
            if not principal.allowed_skus:
                return None
            allowed = sorted(principal.allowed_skus)
            with connect() as c:
                row = c.execute(
                    f"SELECT sku, name, stock FROM inventory WHERE sku=? AND sku IN ({_placeholders(len(allowed))})",
                    (sku, *allowed),
                ).fetchone()
                return dict(row) if row else None
    with connect() as c:
        row = c.execute(
            "SELECT sku, name, stock FROM inventory WHERE sku=?", (sku,)
        ).fetchone()
        return dict(row) if row else None


def all_inventory(principal: UserPrincipal | None = None) -> list[dict]:
    if principal is not None:
        principal.require_permission(INVENTORY_READ, "inventory:*")
        if principal.allowed_skus is not None:
            if not principal.allowed_skus:
                return []
            allowed = sorted(principal.allowed_skus)
            with connect() as c:
                return [
                    dict(r)
                    for r in c.execute(
                        f"SELECT sku, name, stock FROM inventory WHERE sku IN ({_placeholders(len(allowed))}) ORDER BY sku",
                        tuple(allowed),
                    )
                ]
    with connect() as c:
        return [
            dict(r)
            for r in c.execute("SELECT sku, name, stock FROM inventory ORDER BY sku")
        ]


def suppliers(sku: str, principal: UserPrincipal | None = None) -> list[dict]:
    clauses = ["sku=?"]
    params: list = [sku]
    if principal is not None:
        principal.require_permission(SUPPLIER_READ, f"supplier:{sku}")
        if principal.allowed_skus is not None:
            if not principal.allowed_skus:
                return []
            allowed = sorted(principal.allowed_skus)
            clauses.append(f"sku IN ({_placeholders(len(allowed))})")
            params.extend(allowed)
        if not principal.can_view_unapproved_suppliers:
            clauses.append("approved=1")
    where = " AND ".join(clauses)
    with connect() as c:
        return [
            dict(r)
            for r in c.execute(
                f"""
                SELECT sku, supplier, unit_cents, lead_days, capacity, approved
                FROM suppliers
                WHERE {where}
                ORDER BY supplier
                """,
                tuple(params),
            )
        ]


def all_suppliers(principal: UserPrincipal | None = None) -> list[dict]:
    clauses: list[str] = []
    params: list = []
    if principal is not None:
        principal.require_permission(SUPPLIER_READ, "supplier:*")
        if principal.allowed_skus is not None:
            if not principal.allowed_skus:
                return []
            allowed = sorted(principal.allowed_skus)
            clauses.append(f"sku IN ({_placeholders(len(allowed))})")
            params.extend(allowed)
        if not principal.can_view_unapproved_suppliers:
            clauses.append("approved=1")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with connect() as c:
        return [
            dict(r)
            for r in c.execute(
                f"""
                SELECT sku, supplier, unit_cents, lead_days, capacity, approved
                FROM suppliers
                {where}
                ORDER BY sku, supplier
                """,
                tuple(params),
            )
        ]


def all_policies(principal: UserPrincipal | None = None) -> list[dict]:
    clauses: list[str] = []
    params: list = []
    if principal is not None:
        principal.require_permission(POLICY_READ, "policy:*")
        allowed_classes = sorted(principal.allowed_policy_classifications)
        if not allowed_classes:
            return []
        clauses.append(f"classification IN ({_placeholders(len(allowed_classes))})")
        params.extend(allowed_classes)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with connect() as c:
        return [
            dict(r)
            for r in c.execute(
                f"SELECT id, title, text, classification FROM policies {where} ORDER BY id",
                tuple(params),
            )
        ]


# --- Operational & governance audit helpers ---


def audit(
    c: sqlite3.Connection,
    rid: str,
    actor: str,
    event: str,
    detail: dict,
    *,
    user_id: str | None = None,
    role: str | None = None,
    correlation_id: str | None = None,
) -> None:
    resolved_role = role or actor
    resolved_uid = user_id or legacy_role_to_user_id(actor)
    c.execute(
        """
        INSERT INTO audit(
            request_id, actor, event, timestamp, detail,
            user_id, role, correlation_id
        ) VALUES(?,?,?,?,?,?,?,?)
        """,
        (
            rid,
            actor,
            event,
            datetime.now(timezone.utc).isoformat(),
            json.dumps(detail),
            resolved_uid,
            resolved_role,
            correlation_id or current_correlation_id(),
        ),
    )


def admin_audit(limit: int = 100) -> list[dict]:
    with connect() as c:
        return [
            dict(r)
            for r in c.execute(
                """
                SELECT id, request_id, actor, event, timestamp, detail,
                       user_id, role, correlation_id
                FROM audit
                WHERE actor='admin' OR role='admin'
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, min(int(limit), 500)),),
            )
        ]


def finance_audit(principal: UserPrincipal, limit: int = 100) -> list[dict]:
    principal.require_permission(AUDIT_READ_FINANCE, "audit:finance")
    with connect() as c:
        return [
            dict(r)
            for r in c.execute(
                """
                SELECT id, request_id, actor, event, timestamp, detail,
                       user_id, role, correlation_id
                FROM audit
                WHERE event IN ('recommendation_created', 'approved', 'rejected')
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, min(int(limit), 500)),),
            )
        ]


# --- Procurement requests & approvals ---


def save(
    rid: str,
    owner: str,
    result: dict,
    *,
    owner_user_id: str | None = None,
    correlation_id: str | None = None,
) -> None:
    assert_no_auto_purchase_order(result)
    uid = owner_user_id or legacy_role_to_user_id(owner)
    cid = correlation_id or result.get("correlation_id") or current_correlation_id()
    now = datetime.now(timezone.utc).isoformat()
    payload = {
        **result,
        "owner_user_id": uid,
        "owner_role": owner,
        "correlation_id": cid,
        "order_created": False,
        "human_approval_required": result.get("status") == "pending_approval",
    }
    with connect() as c:
        c.execute(
            """
            INSERT INTO requests(
                id, owner, status, payload, owner_user_id, correlation_id, created_at
            ) VALUES(?,?,?,?,?,?,?)
            """,
            (rid, owner, payload["status"], json.dumps(payload), uid, cid, now),
        )
        audit(
            c,
            rid,
            owner,
            "recommendation_created",
            {
                "status": payload["status"],
                "trace": payload.get("trace", []),
                "order_created": False,
                "correlation_id": cid,
            },
            user_id=uid,
            role=owner,
            correlation_id=cid,
        )


def get(
    rid: str,
    actor: str | UserPrincipal,
    buyer: bool = False,
) -> dict | None:
    """Fetch a single request with SQL-enforced per-user ownership checks."""
    with connect() as c:
        if isinstance(actor, UserPrincipal):
            if actor.has_permission(REQUEST_READ_ALL):
                row = c.execute(
                    "SELECT * FROM requests WHERE id=?", (rid,)
                ).fetchone()
            else:
                row = c.execute(
                    "SELECT * FROM requests WHERE id=? AND owner_user_id=?",
                    (rid, actor.user_id),
                ).fetchone()
        else:
            if buyer:
                row = c.execute(
                    "SELECT * FROM requests WHERE id=?", (rid,)
                ).fetchone()
            else:
                row = c.execute(
                    "SELECT * FROM requests WHERE id=? AND owner=?",
                    (rid, actor),
                ).fetchone()
        if not row:
            return None
        result = json.loads(row["payload"])
        result.update(
            id=rid,
            status=row["status"],
            owner=row["owner"],
            owner_user_id=row["owner_user_id"] or legacy_role_to_user_id(row["owner"]),
            order_created=False,
        )
        result["audit"] = [
            dict(r)
            for r in c.execute(
                """
                SELECT actor, event, timestamp, detail, user_id, role, correlation_id
                FROM audit
                WHERE request_id=?
                ORDER BY id
                """,
                (rid,),
            )
        ]
        return result


def list_requests(principal: UserPrincipal, limit: int = 100) -> list[dict]:
    """List requests filtered at the SQL layer by role/ownership."""
    safe_limit = max(1, min(int(limit), 500))
    with connect() as c:
        if principal.has_permission(REQUEST_READ_ALL):
            rows = c.execute(
                "SELECT id, owner, owner_user_id, status, payload, correlation_id, created_at FROM requests ORDER BY rowid DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT id, owner, owner_user_id, status, payload, correlation_id, created_at FROM requests WHERE owner_user_id=? ORDER BY rowid DESC LIMIT ?",
                (principal.user_id, safe_limit),
            ).fetchall()
    out = []
    for r in rows:
        payload = json.loads(r["payload"])
        rec = payload.get("recommendation") or {}
        req = payload.get("request") or {}
        out.append(
            {
                "id": r["id"],
                "owner": r["owner"],
                "owner_user_id": r["owner_user_id"] or legacy_role_to_user_id(r["owner"]),
                "status": r["status"],
                "sku": req.get("sku"),
                "quantity": req.get("quantity"),
                "budget_cents": req.get("budget_cents"),
                "shortage": payload.get("shortage"),
                "recommended_supplier": rec.get("supplier"),
                "recommended_total_cents": rec.get("total_cents"),
                "order_created": False,
                "correlation_id": r["correlation_id"],
                "created_at": r["created_at"],
            }
        )
    return out


def decide(
    rid: str,
    actor: str | UserPrincipal,
    action: str,
    reason: str,
    *,
    correlation_id: str | None = None,
) -> dict | None:
    if isinstance(actor, UserPrincipal):
        actor.require_permission(DECISION_APPROVE, f"request:{rid}")
        actor_role = actor.role
        actor_uid = actor.user_id
    else:
        actor_role = actor
        actor_uid = legacy_role_to_user_id(actor)

    cid = correlation_id or current_correlation_id()
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT status FROM requests WHERE id=?", (rid,)).fetchone()
        if not row:
            return None
        if row["status"] != "pending_approval":
            raise ValueError("Request is not pending approval")
        status = "approved" if action == "approve" else "rejected"
        c.execute("UPDATE requests SET status=? WHERE id=?", (status, rid))
        audit(
            c,
            rid,
            actor_role,
            status,
            {
                "reason": reason,
                "order_created": False,
                "correlation_id": cid,
            },
            user_id=actor_uid,
            role=actor_role,
            correlation_id=cid,
        )
    return get(rid, actor, True)


def financial_summary(principal: UserPrincipal) -> dict:
    """Compute exact integer-cent procurement exposure report for Finance role."""
    principal.require_permission(FINANCE_READ, "finance:summary")
    with connect() as c:
        rows = c.execute(
            "SELECT id, owner, owner_user_id, status, payload FROM requests ORDER BY rowid DESC"
        ).fetchall()
        sup_stats = c.execute(
            """
            SELECT COUNT(*) AS total_offers,
                   SUM(CASE WHEN approved=1 THEN 1 ELSE 0 END) AS approved_offers,
                   SUM(CASE WHEN approved=0 THEN 1 ELSE 0 END) AS unapproved_offers,
                   MIN(unit_cents) AS min_unit_cents,
                   MAX(unit_cents) AS max_unit_cents
            FROM suppliers
            """
        ).fetchone()

    status_counts: dict[str, int] = {}
    pending_exposure_cents = 0
    approved_value_cents = 0
    rejected_value_cents = 0
    supplier_totals: dict[str, int] = {}

    for r in rows:
        st = r["status"]
        status_counts[st] = status_counts.get(st, 0) + 1
        payload = json.loads(r["payload"])
        rec = payload.get("recommendation") or {}
        total = rec.get("total_cents")
        supplier_name = rec.get("supplier")
        if type(total) is int and total >= 0:
            if st == "pending_approval":
                pending_exposure_cents += total
            elif st == "approved":
                approved_value_cents += total
            elif st == "rejected":
                rejected_value_cents += total
            if supplier_name and st in {"pending_approval", "approved"}:
                supplier_totals[supplier_name] = (
                    supplier_totals.get(supplier_name, 0) + total
                )

    return {
        "currency": "USD",
        "arithmetic": "exact_integer_cents",
        "total_requests": len(rows),
        "status_counts": status_counts,
        "pending_exposure_cents": pending_exposure_cents,
        "approved_value_cents": approved_value_cents,
        "rejected_value_cents": rejected_value_cents,
        "supplier_exposure_cents": dict(sorted(supplier_totals.items())),
        "supplier_catalog": {
            "total_offers": sup_stats["total_offers"] or 0,
            "approved_offers": sup_stats["approved_offers"] or 0,
            "unapproved_offers": sup_stats["unapproved_offers"] or 0,
            "min_unit_cents": sup_stats["min_unit_cents"],
            "max_unit_cents": sup_stats["max_unit_cents"],
        },
        "orders_automatically_created": 0,
    }


# --- Administrator CRUD operations ---


def create_product(sku: str, name: str, stock: int, actor: str) -> dict:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        if c.execute("SELECT 1 FROM inventory WHERE sku=?", (sku,)).fetchone():
            raise ValueError(f"Product SKU {sku} already exists")
        c.execute(
            "INSERT INTO inventory(sku,name,stock) VALUES(?,?,?)", (sku, name, stock)
        )
        after = {"sku": sku, "name": name, "stock": stock}
        audit(c, f"inventory:{sku}", actor, "product_created", {"after": after})
        return after


def update_product(sku: str, name: str, stock: int, actor: str) -> dict | None:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute(
            "SELECT sku, name, stock FROM inventory WHERE sku=?", (sku,)
        ).fetchone()
        if not existing:
            return None
        before = dict(existing)
        c.execute(
            "UPDATE inventory SET name=?, stock=? WHERE sku=?", (name, stock, sku)
        )
        after = {"sku": sku, "name": name, "stock": stock}
        audit(
            c,
            f"inventory:{sku}",
            actor,
            "product_updated",
            {"before": before, "after": after},
        )
        return after


def delete_product(sku: str, actor: str) -> bool:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute(
            "SELECT sku, name, stock FROM inventory WHERE sku=?", (sku,)
        ).fetchone()
        if not existing:
            return False
        count = c.execute(
            "SELECT COUNT(*) FROM suppliers WHERE sku=?", (sku,)
        ).fetchone()[0]
        if count > 0:
            raise ValueError(
                f"Cannot delete SKU {sku}: {count} supplier offer(s) reference it"
            )
        c.execute("DELETE FROM inventory WHERE sku=?", (sku,))
        audit(
            c,
            f"inventory:{sku}",
            actor,
            "product_deleted",
            {"before": dict(existing)},
        )
        return True


def create_supplier(
    sku: str,
    supplier: str,
    unit_cents: int,
    lead_days: int,
    capacity: int,
    approved: bool,
    actor: str,
) -> dict:
    approved_int = 1 if approved else 0
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        if not c.execute("SELECT 1 FROM inventory WHERE sku=?", (sku,)).fetchone():
            raise KeyError(f"Unknown product SKU {sku}")
        if c.execute(
            "SELECT 1 FROM suppliers WHERE sku=? AND supplier=?", (sku, supplier)
        ).fetchone():
            raise ValueError(f"Supplier '{supplier}' for SKU {sku} already exists")
        c.execute(
            "INSERT INTO suppliers(sku,supplier,unit_cents,lead_days,capacity,approved) VALUES(?,?,?,?,?,?)",
            (sku, supplier, unit_cents, lead_days, capacity, approved_int),
        )
        after = {
            "sku": sku,
            "supplier": supplier,
            "unit_cents": unit_cents,
            "lead_days": lead_days,
            "capacity": capacity,
            "approved": approved_int,
        }
        audit(
            c,
            f"supplier:{sku}:{supplier}",
            actor,
            "supplier_created",
            {"after": after},
        )
        return after


def update_supplier(
    sku: str,
    supplier: str,
    unit_cents: int,
    lead_days: int,
    capacity: int,
    approved: bool,
    actor: str,
) -> dict | None:
    approved_int = 1 if approved else 0
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute(
            "SELECT sku, supplier, unit_cents, lead_days, capacity, approved FROM suppliers WHERE sku=? AND supplier=?",
            (sku, supplier),
        ).fetchone()
        if not existing:
            return None
        before = dict(existing)
        c.execute(
            "UPDATE suppliers SET unit_cents=?, lead_days=?, capacity=?, approved=? WHERE sku=? AND supplier=?",
            (unit_cents, lead_days, capacity, approved_int, sku, supplier),
        )
        after = {
            "sku": sku,
            "supplier": supplier,
            "unit_cents": unit_cents,
            "lead_days": lead_days,
            "capacity": capacity,
            "approved": approved_int,
        }
        audit(
            c,
            f"supplier:{sku}:{supplier}",
            actor,
            "supplier_updated",
            {"before": before, "after": after},
        )
        return after


def delete_supplier(sku: str, supplier: str, actor: str) -> bool:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute(
            "SELECT sku, supplier, unit_cents, lead_days, capacity, approved FROM suppliers WHERE sku=? AND supplier=?",
            (sku, supplier),
        ).fetchone()
        if not existing:
            return False
        c.execute(
            "DELETE FROM suppliers WHERE sku=? AND supplier=?", (sku, supplier)
        )
        audit(
            c,
            f"supplier:{sku}:{supplier}",
            actor,
            "supplier_deleted",
            {"before": dict(existing)},
        )
        return True


def create_policy(
    pid: str,
    title: str,
    text: str,
    actor: str,
    classification: str = "public",
) -> dict:
    cls = classification if classification in VALID_POLICY_CLASSIFICATIONS else "public"
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        if c.execute("SELECT 1 FROM policies WHERE id=?", (pid,)).fetchone():
            raise ValueError(f"Policy ID {pid} already exists")
        c.execute(
            "INSERT INTO policies(id,title,text,classification) VALUES(?,?,?,?)",
            (pid, title, text, cls),
        )
        after = {"id": pid, "title": title, "text": text, "classification": cls}
        audit(c, f"policy:{pid}", actor, "policy_created", {"after": after})
        return after


def update_policy(
    pid: str,
    title: str,
    text: str,
    actor: str,
    classification: str | None = None,
) -> dict | None:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute(
            "SELECT id, title, text, classification FROM policies WHERE id=?", (pid,)
        ).fetchone()
        if not existing:
            return None
        before = dict(existing)
        cls = (
            classification
            if classification in VALID_POLICY_CLASSIFICATIONS
            else before["classification"]
        )
        c.execute(
            "UPDATE policies SET title=?, text=?, classification=? WHERE id=?",
            (title, text, cls, pid),
        )
        after = {"id": pid, "title": title, "text": text, "classification": cls}
        audit(
            c,
            f"policy:{pid}",
            actor,
            "policy_updated",
            {"before": before, "after": after},
        )
        return after


def delete_policy(pid: str, actor: str) -> bool:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        existing = c.execute(
            "SELECT id, title, text, classification FROM policies WHERE id=?", (pid,)
        ).fetchone()
        if not existing:
            return False
        c.execute("DELETE FROM policies WHERE id=?", (pid,))
        audit(
            c,
            f"policy:{pid}",
            actor,
            "policy_deleted",
            {"before": dict(existing)},
        )
        return True


def import_inventory_rows(rows: list[dict], mode: str, actor: str) -> dict:
    inserted = updated = skipped = 0
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        for r in rows:
            exists = c.execute(
                "SELECT 1 FROM inventory WHERE sku=?", (r["sku"],)
            ).fetchone()
            if exists:
                if mode == "upsert":
                    c.execute(
                        "UPDATE inventory SET name=?, stock=? WHERE sku=?",
                        (r["name"], r["stock"], r["sku"]),
                    )
                    updated += 1
                else:
                    skipped += 1
            else:
                c.execute(
                    "INSERT INTO inventory(sku,name,stock) VALUES(?,?,?)",
                    (r["sku"], r["name"], r["stock"]),
                )
                inserted += 1
        summary = {
            "mode": mode,
            "inserted": inserted,
            "updated": updated,
            "skipped": skipped,
            "total": len(rows),
        }
        audit(c, "import:inventory", actor, "inventory_csv_imported", summary)
    return summary


def import_supplier_rows(rows: list[dict], mode: str, actor: str) -> dict:
    inserted = updated = skipped = 0
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        missing_skus = sorted(
            {
                r["sku"]
                for r in rows
                if not c.execute(
                    "SELECT 1 FROM inventory WHERE sku=?", (r["sku"],)
                ).fetchone()
            }
        )
        if missing_skus:
            raise ValueError("Unknown product SKU(s): " + ", ".join(missing_skus))
        for r in rows:
            approved_int = 1 if r["approved"] else 0
            exists = c.execute(
                "SELECT 1 FROM suppliers WHERE sku=? AND supplier=?",
                (r["sku"], r["supplier"]),
            ).fetchone()
            if exists:
                if mode == "upsert":
                    c.execute(
                        "UPDATE suppliers SET unit_cents=?, lead_days=?, capacity=?, approved=? WHERE sku=? AND supplier=?",
                        (
                            r["unit_cents"],
                            r["lead_days"],
                            r["capacity"],
                            approved_int,
                            r["sku"],
                            r["supplier"],
                        ),
                    )
                    updated += 1
                else:
                    skipped += 1
            else:
                c.execute(
                    "INSERT INTO suppliers(sku,supplier,unit_cents,lead_days,capacity,approved) VALUES(?,?,?,?,?,?)",
                    (
                        r["sku"],
                        r["supplier"],
                        r["unit_cents"],
                        r["lead_days"],
                        r["capacity"],
                        approved_int,
                    ),
                )
                inserted += 1
        summary = {
            "mode": mode,
            "inserted": inserted,
            "updated": updated,
            "skipped": skipped,
            "total": len(rows),
        }
        audit(c, "import:suppliers", actor, "suppliers_csv_imported", summary)
    return summary
