import csv
import io
import logging
import time
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Request as HTTPRequest
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError

from app import db, rag
from app.auth import (
    AUDIT_READ_ALL,
    AUDIT_READ_FINANCE,
    AUDIT_VERIFY,
    DECISION_APPROVE,
    FINANCE_READ,
    INVENTORY_READ,
    INVENTORY_WRITE,
    POLICY_READ,
    POLICY_WRITE,
    REQUEST_CREATE,
    SUPPLIER_READ_ALL,
    SUPPLIER_WRITE,
    USER_READ,
    AuthenticationError,
    AuthorizationError,
    ConfigurationError,
    UserPrincipal,
    allow_api_key_auth,
    principal_from_row,
    verify_api_key,
)
from app.graph import REQUIRED_POLICY_IDS, run
from app.jwt_utils import (
    decode_and_verify_token,
    is_production,
    issue_access_token,
    jwt_audience,
    jwt_issuer,
    jwt_secret,
)
from app.llm import grounded_draft_with_meta, interpret_with_meta, model_info
from app.logging_utils import (
    configure_logging,
    current_correlation_id,
    reset_request_context,
    sanitize_correlation_id,
    set_request_context,
    update_actor_context,
)
from app.models import (
    CsvImportRequest,
    Decision,
    PolicyCreate,
    PolicyUpdate,
    ProductCreate,
    ProductUpdate,
    Request,
    SupplierCreate,
    SupplierUpdate,
    TextRequest,
    TokenRequest,
)
from app.rag import policy_answer
from app.security_context import SecurityContext, from_principal
from app.tools import list_authorized_tools

configure_logging(logging.INFO)
log = logging.getLogger("copilot")


@asynccontextmanager
async def lifespan(app):
    # Fail closed on startup if APP_ENV=production and JWT_SECRET / credentials are insecure.
    if is_production():
        jwt_secret()
    db.init()
    rag.refresh_index()
    yield


app = FastAPI(
    title="Procurement Copilot | Enterprise AI Security v2.0",
    version="2.0.0",
    description=(
        "Controlled LangGraph procurement workflow with JWT Bearer authentication, "
        "Zero-Trust immutable SecurityContext, 5-role RBAC (Employee, Buyer, Finance, "
        "Admin, Auditor) enforced at API/tool/SQL layers, SHA-256 hash-chained "
        "tamper-evident audit logs, indirect prompt-injection quarantine, deterministic "
        "exact integer-cent calculations, and mandatory human buyer approval."
    ),
    lifespan=lifespan,
)


@app.middleware("http")
async def traceability_and_security_headers(request: HTTPRequest, call_next):
    cid = sanitize_correlation_id(request.headers.get("x-correlation-id"))
    tokens = set_request_context(cid)
    request.state.correlation_id = cid
    started = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        log.exception(
            "Unhandled request exception",
            extra={
                "fields": {
                    "event": "unhandled_error",
                    "method": request.method,
                    "path": request.url.path,
                }
            },
        )
        response = JSONResponse(
            status_code=500,
            content={
                "detail": "Internal server error",
                "error_code": "internal_error",
                "correlation_id": cid,
            },
        )
    duration_ms = round((time.perf_counter() - started) * 1000, 1)
    response.headers["X-Correlation-ID"] = cid
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    log.info(
        "%s %s %s %.1fms",
        request.method,
        request.url.path,
        response.status_code,
        duration_ms,
        extra={
            "fields": {
                "event": "http_request",
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
                "user_id": getattr(request.state, "user_id", None),
                "role": getattr(request.state, "role", None),
            }
        },
    )
    reset_request_context(tokens)
    return response


@app.exception_handler(AuthorizationError)
async def authorization_exception_handler(request: HTTPRequest, exc: AuthorizationError):
    cid = getattr(request.state, "correlation_id", current_correlation_id())
    return JSONResponse(
        status_code=403,
        content={"detail": str(exc), "error_code": "forbidden", "correlation_id": cid},
        headers={"X-Correlation-ID": cid},
    )


def _lookup_user_by_id(user_id: str) -> dict | None:
    for row in db.auth_users():
        if row["user_id"] == user_id and row.get("active", 1):
            return row
    return None


def current_context(
    request: HTTPRequest,
    authorization: str = Header(default=""),
    x_api_key: str = Header(default=""),
) -> SecurityContext:
    """Resolve immutable SecurityContext from verified JWT Bearer or dev API key.

    Client headers like X-Role, X-User-Id, X-Is-Admin are completely ignored.
    """
    cid = getattr(request.state, "correlation_id", current_correlation_id())
    auth_header = (authorization or "").strip()

    try:
        if auth_header:
            if not auth_header.lower().startswith("bearer "):
                raise AuthenticationError("token_malformed: expected Bearer scheme")
            raw_token = auth_header[7:].strip()
            claims = decode_and_verify_token(raw_token)
            user_row = _lookup_user_by_id(str(claims["sub"]))
            if user_row is None:
                raise AuthenticationError("token_unknown_user: user not active")
            principal = principal_from_row(user_row)
            # Never trust a claimed role or scope wider than server-side DB permissions!
            if claims.get("role") != principal.role:
                raise AuthenticationError("token_role_mismatch: claimed role rejected")
            token_scopes = frozenset(claims.get("scopes") or [])
            effective_scopes = (
                principal.permissions & token_scopes
                if token_scopes
                else principal.permissions
            )
            ctx = SecurityContext(
                user_id=principal.user_id,
                display_name=principal.display_name,
                role=principal.role,
                department=principal.department,
                request_id=cid,
                scopes=effective_scopes,
                allowed_skus=principal.allowed_skus,
                can_view_unapproved_suppliers=principal.can_view_unapproved_suppliers,
                allowed_policy_classifications=frozenset(
                    principal.allowed_policy_classifications
                ),
                auth_method="jwt",
                token_jti=str(claims["jti"]),
            )
        elif x_api_key:
            if not allow_api_key_auth():
                raise AuthenticationError("API key authentication is disabled; use JWT Bearer token")
            principal = verify_api_key(x_api_key, db.auth_users())
            ctx = from_principal(principal, request_id=cid, auth_method="api_key")
        else:
            raise AuthenticationError("Missing authentication credentials")
    except ConfigurationError as exc:
        log.error(
            "Authentication configuration error",
            extra={"fields": {"event": "auth_config_error"}},
        )
        raise HTTPException(500, str(exc))
    except AuthenticationError as exc:
        db.record_auth_audit(
            correlation_id=cid,
            user_id="anonymous",
            role="none",
            agent_name="api_gateway",
            tool_name="authenticate",
            action="authenticate",
            resource=f"{request.method} {request.url.path}",
            decision="deny",
            reason=str(exc),
        )
        raise HTTPException(401, f"Authentication failed: {exc}")

    request.state.user_id = ctx.user_id
    request.state.role = ctx.role
    update_actor_context(ctx.user_id, ctx.role)
    return ctx


def current_user(ctx: SecurityContext = Depends(current_context)) -> UserPrincipal:
    return ctx.to_principal()


def require_scope(permission: str):
    """Build a FastAPI dependency enforcing permission scope and logging denials."""

    def _checker(
        request: HTTPRequest,
        ctx: SecurityContext = Depends(current_context),
    ) -> SecurityContext:
        if not ctx.has_scope(permission):
            reason = f"Role '{ctx.role}' lacks permission '{permission}'"
            db.record_auth_audit(
                correlation_id=ctx.request_id,
                user_id=ctx.user_id,
                role=ctx.role,
                agent_name="api_gateway",
                tool_name="rbac_check",
                action=permission,
                resource=f"{request.method} {request.url.path}",
                decision="deny",
                reason=reason,
                detail={"auth_method": ctx.auth_method, "token_jti": ctx.token_jti},
            )
            raise HTTPException(403, reason)
        return ctx

    return _checker


# Role / scope dependencies.
require_buyer = require_scope(DECISION_APPROVE)
require_finance = require_scope(FINANCE_READ)
require_finance_audit = require_scope(AUDIT_READ_FINANCE)
require_admin_inv = require_scope(INVENTORY_WRITE)
require_admin_sup = require_scope(SUPPLIER_WRITE)
require_admin_pol = require_scope(POLICY_WRITE)
require_audit_read = require_scope(AUDIT_READ_ALL)
require_audit_verify = require_scope(AUDIT_VERIFY)
require_admin_users = require_scope(USER_READ)
require_request_create = require_scope(REQUEST_CREATE)


def _parse_bool(raw: str) -> bool:
    v = (raw or "").strip().lower()
    if v in {"1", "true", "yes"}:
        return True
    if v in {"0", "false", "no"}:
        return False
    raise ValueError(f"Invalid boolean '{raw}' (use 1/0 or true/false)")


def _parse_int(raw: str, field: str) -> int:
    s = (raw or "").strip()
    if (
        not s
        or (s.startswith("-") and not s[1:].isdigit())
        or (not s.startswith("-") and not s.isdigit())
    ):
        raise ValueError(f"{field} must be an integer, got '{raw}'")
    return int(s)


def _csv_response(rows: list[dict], fieldnames: list[str], filename: str) -> Response:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/health")
def health():
    with db.connect() as c:
        c.execute("SELECT 1 FROM inventory LIMIT 1")
    return {
        "status": "ok",
        "version": "2.0.0",
        "rbac": "zero_trust_jwt_sql_and_tool_layer",
        "auth_methods": ["jwt_hs256", "api_key"] if allow_api_key_auth() else ["jwt_hs256"],
        "jwt_issuer": jwt_issuer(),
        "jwt_audience": jwt_audience(),
        "audit_integrity": "sha256_hash_chain_append_only",
        "auto_po_execution": False,
        **model_info(),
    }


@app.post("/api/auth/token")
def issue_token(
    request: HTTPRequest,
    body: TokenRequest,
):
    """Exchange a valid user credential for a short-lived signed JWT Bearer token."""
    cid = getattr(request.state, "correlation_id", current_correlation_id())
    try:
        principal = verify_api_key(body.api_key, db.auth_users())
        token, expires_at, jti = issue_access_token(
            user_id=principal.user_id,
            role=principal.role,
            scopes=principal.permissions,
            department=principal.department,
        )
    except ConfigurationError as exc:
        raise HTTPException(500, str(exc))
    except AuthenticationError:
        db.record_auth_audit(
            correlation_id=cid,
            user_id="anonymous",
            role="none",
            agent_name="auth_service",
            tool_name="token_issue",
            action="jwt_issue",
            resource="POST /api/auth/token",
            decision="deny",
            reason="Invalid credentials supplied for token exchange",
        )
        raise HTTPException(401, "Invalid credentials")

    db.record_auth_audit(
        correlation_id=cid,
        user_id=principal.user_id,
        role=principal.role,
        agent_name="auth_service",
        tool_name="token_issue",
        action="jwt_issue",
        resource="POST /api/auth/token",
        decision="allow",
        reason="Short-lived JWT issued",
        detail={"jti": jti, "expires_at": expires_at},
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": expires_at,
        "jti": jti,
        "user": principal.to_public_dict(),
    }


@app.get("/api/me")
def whoami(ctx: SecurityContext = Depends(current_context)):
    """Return the requesting user's server-resolved identity, auth method, and tools."""
    return {
        **ctx.to_principal().to_public_dict(),
        "auth_method": ctx.auth_method,
        "token_jti": ctx.token_jti,
        "request_id": ctx.request_id,
        "authorized_tools": list_authorized_tools(ctx),
    }


@app.get("/api/products")
def list_products(ctx: SecurityContext = Depends(require_scope(INVENTORY_READ))):
    return {"products": db.all_inventory(principal=ctx.to_principal())}


@app.post("/api/interpret")
def parse(
    body: TextRequest,
    ctx: SecurityContext = Depends(require_request_create),
):
    try:
        result = interpret_with_meta(body.text, principal=ctx.to_principal())
        return {
            "draft": result["draft"].model_dump(),
            "review_required": True,
            "mode": result["mode"],
            "active_model": result["active_model"],
            "latency_ms": result["latency_ms"],
            "fallback_used": result["fallback_used"],
            "fallback_reason": result["fallback_reason"],
            "security_flags": result["security_flags"],
            "correlation_id": ctx.request_id,
        }
    except AuthorizationError as exc:
        db.record_auth_audit(
            correlation_id=ctx.request_id,
            user_id=ctx.user_id,
            role=ctx.role,
            agent_name="interpret_adapter",
            tool_name="interpret",
            action="interpret:sku_access",
            resource="api:/api/interpret",
            decision="deny",
            reason=str(exc),
        )
        raise HTTPException(403, str(exc))
    except Exception:
        log.warning("Interpretation failed (input or provider)")
        raise HTTPException(
            422, "Unable to interpret request. Enter explicit fields in the form."
        )


@app.post("/api/requests", status_code=201)
def create(
    body: Request,
    ctx: SecurityContext = Depends(require_request_create),
):
    try:
        result = run(body, security_context=ctx)
        rid = str(uuid4())
        db.save(
            rid,
            ctx.role,
            result,
            owner_user_id=ctx.user_id,
            correlation_id=ctx.request_id,
        )
        return db.get(rid, ctx.to_principal())
    except AuthorizationError as exc:
        raise HTTPException(403, str(exc))
    except Exception:
        log.exception("Workflow failed")
        raise HTTPException(503, "Workflow unavailable; no recommendation saved")


@app.get("/api/requests")
def list_requests(
    limit: int = 100,
    ctx: SecurityContext = Depends(current_context),
):
    return {"requests": db.list_requests(ctx.to_principal(), limit=limit)}


@app.get("/api/requests/{rid}")
def read(rid: str, ctx: SecurityContext = Depends(current_context)):
    result = db.get(rid, ctx.to_principal())
    if result is None:
        db.record_auth_audit(
            correlation_id=ctx.request_id,
            user_id=ctx.user_id,
            role=ctx.role,
            agent_name="api_gateway",
            tool_name="request_read",
            action="request:read",
            resource=f"request:{rid}",
            decision="deny",
            reason="Request not found or caller is not authorized owner",
        )
        raise HTTPException(404, "Request not found")
    return result


@app.post("/api/requests/{rid}/decision")
def decision(
    rid: str,
    body: Decision,
    ctx: SecurityContext = Depends(require_buyer),
):
    try:
        result = db.decide(
            rid,
            ctx.to_principal(),
            body.action,
            body.reason,
            correlation_id=ctx.request_id,
        )
    except ValueError as e:
        raise HTTPException(409, str(e))
    if result is None:
        raise HTTPException(404, "Request not found")
    db.record_auth_audit(
        correlation_id=ctx.request_id,
        user_id=ctx.user_id,
        role=ctx.role,
        agent_name="human_approval",
        tool_name="buyer_decision",
        action=f"decision:{body.action}",
        resource=f"request:{rid}",
        decision="allow",
        reason=body.reason,
        detail={"order_created": False, "auth_method": ctx.auth_method},
    )
    return result


@app.post("/api/policy")
def policy(
    body: TextRequest,
    ctx: SecurityContext = Depends(require_scope(POLICY_READ)),
):
    result = policy_answer(body.text, principal=ctx.to_principal())
    draft = grounded_draft_with_meta(body.text, result["sources"])
    result["unverified_ai_summary"] = draft["summary"]
    result["model_mode"] = draft["mode"]
    result["active_model"] = draft["active_model"]
    result["latency_ms"] = draft["latency_ms"]
    result["fallback_used"] = draft["fallback_used"]
    result["fallback_reason"] = draft["fallback_reason"]
    result["security_flags"] = sorted(
        set(draft["security_flags"] + result.get("rag_security_flags", []))
    )
    result["quarantined_policy_ids"] = sorted(
        set(
            draft.get("quarantined_policy_ids", [])
            + result.get("quarantined_policy_ids", [])
        )
    )
    result["hallucination_blocked"] = draft["hallucination_blocked"]
    result["hallucinated_citations"] = draft["hallucinated_citations"]
    result["correlation_id"] = ctx.request_id
    if draft["warning"]:
        result["warning"] = draft["warning"]
    return result


# --- Tamper-Evident Audit Integrity Endpoints (Auditor & Admin Read-Only) ---


@app.get("/api/audit/events")
def audit_events(
    limit: int = 100,
    decision: str | None = None,
    user_id: str | None = None,
    ctx: SecurityContext = Depends(require_audit_read),
):
    if decision and decision not in {"allow", "deny"}:
        raise HTTPException(422, "decision filter must be 'allow' or 'deny'")
    return {
        "audit": db.query_auth_audit(
            limit=limit,
            principal=ctx.to_principal(),
            decision=decision,
            user_id=user_id,
        )
    }


@app.get("/api/audit/verify")
def audit_verify(ctx: SecurityContext = Depends(require_audit_verify)):
    return db.verify_auth_audit_chain(principal=ctx.to_principal())


@app.get("/api/audit/checkpoint")
def audit_checkpoint(ctx: SecurityContext = Depends(require_audit_verify)):
    return db.export_audit_checkpoint(ctx.to_principal())


@app.delete("/api/audit/events/{event_id}")
@app.delete("/api/admin/security-audit")
def forbid_audit_delete(
    ctx: SecurityContext = Depends(current_context),
    event_id: str = "all",
):
    """Explicitly deny and log any attempt to delete tamper-evident audit records."""
    db.record_auth_audit(
        correlation_id=ctx.request_id,
        user_id=ctx.user_id,
        role=ctx.role,
        agent_name="audit_guard",
        tool_name="audit_delete",
        action="audit:delete",
        resource=f"auth_audit:{event_id}",
        decision="deny",
        reason="Audit logs are append-only; deletion is forbidden for all roles",
    )
    raise HTTPException(403, "Audit logs are append-only and cannot be deleted")


# --- Finance Role Oversight Endpoints (Read-Only, Exact Integer Cents) ---


@app.get("/api/finance/summary")
def finance_summary(ctx: SecurityContext = Depends(require_finance)):
    return db.financial_summary(ctx.to_principal())


@app.get("/api/finance/suppliers")
def finance_suppliers(ctx: SecurityContext = Depends(require_finance)):
    principal = ctx.to_principal()
    principal.require_permission(SUPPLIER_READ_ALL, "finance:suppliers")
    return {"suppliers": db.all_suppliers(principal=principal)}


@app.get("/api/finance/requests")
def finance_requests(
    limit: int = 100,
    ctx: SecurityContext = Depends(require_finance),
):
    return {"requests": db.list_requests(ctx.to_principal(), limit=limit)}


@app.get("/api/finance/audit")
def finance_audit_log(
    limit: int = 100,
    ctx: SecurityContext = Depends(require_finance_audit),
):
    return {"audit": db.finance_audit(ctx.to_principal(), limit=limit)}


@app.get("/api/finance/export/requests")
def finance_export_requests(ctx: SecurityContext = Depends(require_finance)):
    rows = db.list_requests(ctx.to_principal(), limit=500)
    return _csv_response(
        rows,
        [
            "id",
            "owner",
            "owner_user_id",
            "status",
            "sku",
            "quantity",
            "budget_cents",
            "shortage",
            "recommended_supplier",
            "recommended_total_cents",
            "order_created",
            "correlation_id",
            "created_at",
        ],
        "finance_requests.csv",
    )


# --- Administrator CRUD, Identity & Governance Endpoints ---


@app.get("/api/admin/products")
def admin_list_products(ctx: SecurityContext = Depends(require_admin_inv)):
    return {"products": db.all_inventory(principal=ctx.to_principal())}


@app.post("/api/admin/products", status_code=201)
def admin_create_product(
    body: ProductCreate,
    ctx: SecurityContext = Depends(require_admin_inv),
):
    try:
        return db.create_product(body.sku, body.name, body.stock, ctx.role)
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.put("/api/admin/products/{sku}")
def admin_update_product(
    sku: str,
    body: ProductUpdate,
    ctx: SecurityContext = Depends(require_admin_inv),
):
    updated = db.update_product(sku, body.name, body.stock, ctx.role)
    if updated is None:
        raise HTTPException(404, "Product not found")
    return updated


@app.delete("/api/admin/products/{sku}")
def admin_delete_product(
    sku: str,
    ctx: SecurityContext = Depends(require_admin_inv),
):
    try:
        deleted = db.delete_product(sku, ctx.role)
    except ValueError as e:
        raise HTTPException(409, str(e))
    if not deleted:
        raise HTTPException(404, "Product not found")
    return {"deleted": True, "sku": sku}


@app.get("/api/admin/suppliers")
def admin_list_suppliers(ctx: SecurityContext = Depends(require_admin_sup)):
    return {"suppliers": db.all_suppliers(principal=ctx.to_principal())}


@app.post("/api/admin/suppliers", status_code=201)
def admin_create_supplier(
    body: SupplierCreate,
    ctx: SecurityContext = Depends(require_admin_sup),
):
    try:
        return db.create_supplier(
            body.sku,
            body.supplier,
            body.unit_cents,
            body.lead_days,
            body.capacity,
            body.approved,
            ctx.role,
        )
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.put("/api/admin/suppliers/{sku}/{supplier}")
def admin_update_supplier(
    sku: str,
    supplier: str,
    body: SupplierUpdate,
    ctx: SecurityContext = Depends(require_admin_sup),
):
    updated = db.update_supplier(
        sku,
        supplier,
        body.unit_cents,
        body.lead_days,
        body.capacity,
        body.approved,
        ctx.role,
    )
    if updated is None:
        raise HTTPException(404, "Supplier offer not found")
    return updated


@app.delete("/api/admin/suppliers/{sku}/{supplier}")
def admin_delete_supplier(
    sku: str,
    supplier: str,
    ctx: SecurityContext = Depends(require_admin_sup),
):
    deleted = db.delete_supplier(sku, supplier, ctx.role)
    if not deleted:
        raise HTTPException(404, "Supplier offer not found")
    return {"deleted": True, "sku": sku, "supplier": supplier}


@app.get("/api/admin/policies")
def admin_list_policies(ctx: SecurityContext = Depends(require_admin_pol)):
    rows = [
        {**p, "required_gate": p["id"] in REQUIRED_POLICY_IDS}
        for p in db.all_policies(principal=ctx.to_principal())
    ]
    return {"policies": rows, "rag_index": rag.index_status()}


@app.post("/api/admin/policies", status_code=201)
def admin_create_policy(
    body: PolicyCreate,
    ctx: SecurityContext = Depends(require_admin_pol),
):
    try:
        created = db.create_policy(
            body.id,
            body.title,
            body.text,
            ctx.role,
            classification=body.classification,
        )
    except ValueError as e:
        raise HTTPException(409, str(e))
    return {"policy": created, "rag_index": rag.refresh_index()}


@app.put("/api/admin/policies/{policy_id}")
def admin_update_policy(
    policy_id: str,
    body: PolicyUpdate,
    ctx: SecurityContext = Depends(require_admin_pol),
):
    updated = db.update_policy(
        policy_id,
        body.title,
        body.text,
        ctx.role,
        classification=body.classification,
    )
    if updated is None:
        raise HTTPException(404, "Policy not found")
    return {"policy": updated, "rag_index": rag.refresh_index()}


@app.delete("/api/admin/policies/{policy_id}")
def admin_delete_policy(
    policy_id: str,
    ctx: SecurityContext = Depends(require_admin_pol),
):
    deleted = db.delete_policy(policy_id, ctx.role)
    if not deleted:
        raise HTTPException(404, "Policy not found")
    return {"deleted": True, "id": policy_id, "rag_index": rag.refresh_index()}


@app.post("/api/admin/rag/refresh")
def admin_refresh_rag(ctx: SecurityContext = Depends(require_admin_pol)):
    return {"rag_index": rag.refresh_index()}


@app.get("/api/admin/export/inventory")
def admin_export_inventory(ctx: SecurityContext = Depends(require_admin_inv)):
    return _csv_response(
        db.all_inventory(principal=ctx.to_principal()),
        ["sku", "name", "stock"],
        "inventory.csv",
    )


@app.get("/api/admin/export/suppliers")
def admin_export_suppliers(ctx: SecurityContext = Depends(require_admin_sup)):
    return _csv_response(
        db.all_suppliers(principal=ctx.to_principal()),
        ["sku", "supplier", "unit_cents", "lead_days", "capacity", "approved"],
        "suppliers.csv",
    )


@app.post("/api/admin/import/inventory")
def admin_import_inventory(
    body: CsvImportRequest,
    ctx: SecurityContext = Depends(require_admin_inv),
):
    reader = csv.DictReader(io.StringIO(body.csv_text.strip()))
    required = {"sku", "name", "stock"}
    if not reader.fieldnames or not required.issubset(
        {f.strip() for f in reader.fieldnames}
    ):
        raise HTTPException(422, "CSV header must include: sku,name,stock")
    rows = []
    errors = []
    seen = set()
    for idx, raw in enumerate(reader, start=2):
        if raw.get(None):
            errors.append(f"Row {idx}: unexpected extra columns")
            continue
        try:
            item = ProductCreate(
                sku=(raw.get("sku") or "").strip(),
                name=(raw.get("name") or "").strip(),
                stock=_parse_int(raw.get("stock"), "stock"),
            )
            if item.sku in seen:
                errors.append(f"Row {idx}: duplicate SKU '{item.sku}' within CSV")
                continue
            seen.add(item.sku)
            rows.append(item.model_dump())
        except (ValueError, ValidationError) as e:
            errors.append(f"Row {idx}: {e}")
    if errors:
        raise HTTPException(
            422, {"message": "CSV validation failed; no rows imported", "errors": errors}
        )
    if not rows:
        raise HTTPException(422, "CSV contains no data rows")
    return db.import_inventory_rows(rows, body.mode, ctx.role)


@app.post("/api/admin/import/suppliers")
def admin_import_suppliers(
    body: CsvImportRequest,
    ctx: SecurityContext = Depends(require_admin_sup),
):
    reader = csv.DictReader(io.StringIO(body.csv_text.strip()))
    required = {"sku", "supplier", "unit_cents", "lead_days", "capacity", "approved"}
    if not reader.fieldnames or not required.issubset(
        {f.strip() for f in reader.fieldnames}
    ):
        raise HTTPException(
            422,
            "CSV header must include: sku,supplier,unit_cents,lead_days,capacity,approved",
        )
    rows = []
    errors = []
    seen = set()
    for idx, raw in enumerate(reader, start=2):
        if raw.get(None):
            errors.append(f"Row {idx}: unexpected extra columns")
            continue
        try:
            item = SupplierCreate(
                sku=(raw.get("sku") or "").strip(),
                supplier=(raw.get("supplier") or "").strip(),
                unit_cents=_parse_int(raw.get("unit_cents"), "unit_cents"),
                lead_days=_parse_int(raw.get("lead_days"), "lead_days"),
                capacity=_parse_int(raw.get("capacity"), "capacity"),
                approved=_parse_bool(raw.get("approved")),
            )
            key = (item.sku, item.supplier)
            if key in seen:
                errors.append(
                    f"Row {idx}: duplicate supplier '{item.supplier}' for SKU '{item.sku}' within CSV"
                )
                continue
            seen.add(key)
            rows.append(item.model_dump())
        except (ValueError, ValidationError) as e:
            errors.append(f"Row {idx}: {e}")
    if errors:
        raise HTTPException(
            422, {"message": "CSV validation failed; no rows imported", "errors": errors}
        )
    if not rows:
        raise HTTPException(422, "CSV contains no data rows")
    try:
        return db.import_supplier_rows(rows, body.mode, ctx.role)
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.get("/api/admin/audit")
def admin_audit_log(
    limit: int = 100,
    ctx: SecurityContext = Depends(require_audit_read),
):
    safe_limit = max(1, min(limit, 500))
    return {"audit": db.admin_audit(safe_limit)}


@app.get("/api/admin/security-audit")
def admin_security_audit_log(
    limit: int = 100,
    decision: str | None = None,
    user_id: str | None = None,
    ctx: SecurityContext = Depends(require_audit_read),
):
    if decision and decision not in {"allow", "deny"}:
        raise HTTPException(422, "decision filter must be 'allow' or 'deny'")
    return {
        "audit": db.query_auth_audit(
            limit=limit,
            principal=ctx.to_principal(),
            decision=decision,
            user_id=user_id,
        )
    }


@app.get("/api/admin/users")
def admin_users(ctx: SecurityContext = Depends(require_admin_users)):
    return {"users": db.list_users_public()}


@app.get("/")
def home():
    return FileResponse(db.ROOT / "app/static/index.html")


app.mount("/static", StaticFiles(directory=db.ROOT / "app/static"), name="static")
