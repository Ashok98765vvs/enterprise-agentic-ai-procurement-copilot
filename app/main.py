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
    verify_api_key,
)
from app.graph import REQUIRED_POLICY_IDS, run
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
)
from app.rag import policy_answer
from app.tools import list_authorized_tools

configure_logging(logging.INFO)
log = logging.getLogger("copilot")


@asynccontextmanager
async def lifespan(app):
    db.init()
    rag.refresh_index()
    yield


app = FastAPI(
    title="Procurement Copilot | Enterprise-Ready Demo",
    version="3.0.0",
    description=(
        "Controlled LangGraph procurement workflow with per-user RBAC enforced at the SQL "
        "and tool layers, deterministic exact integer-cent calculations, mandatory human "
        "buyer approval (no automatic PO execution), structured JSON logging, and request "
        "traceability via X-Correlation-ID."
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


def current_user(
    request: HTTPRequest,
    x_api_key: str = Header(default=""),
) -> UserPrincipal:
    """Resolve authenticated UserPrincipal strictly from server-side DB + env checks."""
    cid = getattr(request.state, "correlation_id", current_correlation_id())
    try:
        principal = verify_api_key(x_api_key, db.auth_users())
    except ConfigurationError as exc:
        log.error(
            "RBAC credential configuration error",
            extra={"fields": {"event": "auth_config_error"}},
        )
        raise HTTPException(500, str(exc))
    except AuthenticationError as exc:
        db.record_auth_audit(
            correlation_id=cid,
            user_id="anonymous",
            role="none",
            action="authenticate",
            resource=f"{request.method} {request.url.path}",
            decision="deny",
            reason=str(exc),
        )
        raise HTTPException(401, "Invalid demo API key")
    request.state.user_id = principal.user_id
    request.state.role = principal.role
    update_actor_context(principal.user_id, principal.role)
    return principal


def require_permission(permission: str):
    """Build a FastAPI dependency enforcing permission and logging denials."""

    def _checker(
        request: HTTPRequest,
        principal: UserPrincipal = Depends(current_user),
    ) -> UserPrincipal:
        cid = getattr(request.state, "correlation_id", current_correlation_id())
        if not principal.has_permission(permission):
            reason = f"Role '{principal.role}' lacks permission '{permission}'"
            db.record_auth_audit(
                correlation_id=cid,
                user_id=principal.user_id,
                role=principal.role,
                action=permission,
                resource=f"{request.method} {request.url.path}",
                decision="deny",
                reason=reason,
            )
            raise HTTPException(403, reason)
        return principal

    return _checker


# Convenience role/permission dependencies.
require_buyer = require_permission(DECISION_APPROVE)
require_finance = require_permission(FINANCE_READ)
require_finance_audit = require_permission(AUDIT_READ_FINANCE)
require_admin_inv = require_permission(INVENTORY_WRITE)
require_admin_sup = require_permission(SUPPLIER_WRITE)
require_admin_pol = require_permission(POLICY_WRITE)
require_admin_audit = require_permission(AUDIT_READ_ALL)
require_admin_users = require_permission(USER_READ)
require_request_create = require_permission(REQUEST_CREATE)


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
        "rbac": "per_user_sql_and_tool_layer",
        "auto_po_execution": False,
        **model_info(),
    }


@app.get("/api/me")
def whoami(principal: UserPrincipal = Depends(current_user)):
    """Return the requesting user's server-resolved identity and permissions."""
    return {
        **principal.to_public_dict(),
        "authorized_tools": list_authorized_tools(principal),
    }


@app.get("/api/products")
def list_products(principal: UserPrincipal = Depends(require_permission(INVENTORY_READ))):
    return {"products": db.all_inventory(principal=principal)}


@app.post("/api/interpret")
def parse(
    body: TextRequest,
    principal: UserPrincipal = Depends(require_request_create),
):
    try:
        result = interpret_with_meta(body.text, principal=principal)
        return {
            "draft": result["draft"].model_dump(),
            "review_required": True,
            "mode": result["mode"],
            "active_model": result["active_model"],
            "latency_ms": result["latency_ms"],
            "fallback_used": result["fallback_used"],
            "fallback_reason": result["fallback_reason"],
            "security_flags": result["security_flags"],
            "correlation_id": current_correlation_id(),
        }
    except AuthorizationError as exc:
        db.record_auth_audit(
            correlation_id=current_correlation_id(),
            user_id=principal.user_id,
            role=principal.role,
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
    principal: UserPrincipal = Depends(require_request_create),
):
    cid = current_correlation_id()
    try:
        result = run(body, principal=principal, correlation_id=cid)
        rid = str(uuid4())
        db.save(
            rid,
            principal.role,
            result,
            owner_user_id=principal.user_id,
            correlation_id=cid,
        )
        return db.get(rid, principal)
    except AuthorizationError as exc:
        raise HTTPException(403, str(exc))
    except Exception:
        log.exception("Workflow failed")
        raise HTTPException(503, "Workflow unavailable; no recommendation saved")


@app.get("/api/requests")
def list_requests(
    limit: int = 100,
    principal: UserPrincipal = Depends(current_user),
):
    return {"requests": db.list_requests(principal, limit=limit)}


@app.get("/api/requests/{rid}")
def read(rid: str, principal: UserPrincipal = Depends(current_user)):
    result = db.get(rid, principal)
    if result is None:
        db.record_auth_audit(
            correlation_id=current_correlation_id(),
            user_id=principal.user_id,
            role=principal.role,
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
    principal: UserPrincipal = Depends(require_buyer),
):
    cid = current_correlation_id()
    try:
        result = db.decide(
            rid,
            principal,
            body.action,
            body.reason,
            correlation_id=cid,
        )
    except ValueError as e:
        raise HTTPException(409, str(e))
    if result is None:
        raise HTTPException(404, "Request not found")
    db.record_auth_audit(
        correlation_id=cid,
        user_id=principal.user_id,
        role=principal.role,
        action=f"decision:{body.action}",
        resource=f"request:{rid}",
        decision="allow",
        reason=body.reason,
        detail={"order_created": False},
    )
    return result


@app.post("/api/policy")
def policy(
    body: TextRequest,
    principal: UserPrincipal = Depends(require_permission(POLICY_READ)),
):
    result = policy_answer(body.text, principal=principal)
    draft = grounded_draft_with_meta(body.text, result["sources"])
    result["unverified_ai_summary"] = draft["summary"]
    result["model_mode"] = draft["mode"]
    result["active_model"] = draft["active_model"]
    result["latency_ms"] = draft["latency_ms"]
    result["fallback_used"] = draft["fallback_used"]
    result["fallback_reason"] = draft["fallback_reason"]
    result["security_flags"] = draft["security_flags"]
    result["hallucination_blocked"] = draft["hallucination_blocked"]
    result["hallucinated_citations"] = draft["hallucinated_citations"]
    result["correlation_id"] = current_correlation_id()
    if draft["warning"]:
        result["warning"] = draft["warning"]
    return result


# --- Finance Role Oversight Endpoints (Read-Only, Exact Integer Cents) ---


@app.get("/api/finance/summary")
def finance_summary(principal: UserPrincipal = Depends(require_finance)):
    return db.financial_summary(principal)


@app.get("/api/finance/suppliers")
def finance_suppliers(
    principal: UserPrincipal = Depends(require_finance),
):
    principal.require_permission(SUPPLIER_READ_ALL, "finance:suppliers")
    return {"suppliers": db.all_suppliers(principal=principal)}


@app.get("/api/finance/requests")
def finance_requests(
    limit: int = 100,
    principal: UserPrincipal = Depends(require_finance),
):
    return {"requests": db.list_requests(principal, limit=limit)}


@app.get("/api/finance/audit")
def finance_audit_log(
    limit: int = 100,
    principal: UserPrincipal = Depends(require_finance_audit),
):
    return {"audit": db.finance_audit(principal, limit=limit)}


@app.get("/api/finance/export/requests")
def finance_export_requests(principal: UserPrincipal = Depends(require_finance)):
    rows = db.list_requests(principal, limit=500)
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
def admin_list_products(principal: UserPrincipal = Depends(require_admin_inv)):
    return {"products": db.all_inventory(principal=principal)}


@app.post("/api/admin/products", status_code=201)
def admin_create_product(
    body: ProductCreate,
    principal: UserPrincipal = Depends(require_admin_inv),
):
    try:
        return db.create_product(body.sku, body.name, body.stock, principal.role)
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.put("/api/admin/products/{sku}")
def admin_update_product(
    sku: str,
    body: ProductUpdate,
    principal: UserPrincipal = Depends(require_admin_inv),
):
    updated = db.update_product(sku, body.name, body.stock, principal.role)
    if updated is None:
        raise HTTPException(404, "Product not found")
    return updated


@app.delete("/api/admin/products/{sku}")
def admin_delete_product(
    sku: str,
    principal: UserPrincipal = Depends(require_admin_inv),
):
    try:
        deleted = db.delete_product(sku, principal.role)
    except ValueError as e:
        raise HTTPException(409, str(e))
    if not deleted:
        raise HTTPException(404, "Product not found")
    return {"deleted": True, "sku": sku}


@app.get("/api/admin/suppliers")
def admin_list_suppliers(principal: UserPrincipal = Depends(require_admin_sup)):
    return {"suppliers": db.all_suppliers(principal=principal)}


@app.post("/api/admin/suppliers", status_code=201)
def admin_create_supplier(
    body: SupplierCreate,
    principal: UserPrincipal = Depends(require_admin_sup),
):
    try:
        return db.create_supplier(
            body.sku,
            body.supplier,
            body.unit_cents,
            body.lead_days,
            body.capacity,
            body.approved,
            principal.role,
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
    principal: UserPrincipal = Depends(require_admin_sup),
):
    updated = db.update_supplier(
        sku,
        supplier,
        body.unit_cents,
        body.lead_days,
        body.capacity,
        body.approved,
        principal.role,
    )
    if updated is None:
        raise HTTPException(404, "Supplier offer not found")
    return updated


@app.delete("/api/admin/suppliers/{sku}/{supplier}")
def admin_delete_supplier(
    sku: str,
    supplier: str,
    principal: UserPrincipal = Depends(require_admin_sup),
):
    deleted = db.delete_supplier(sku, supplier, principal.role)
    if not deleted:
        raise HTTPException(404, "Supplier offer not found")
    return {"deleted": True, "sku": sku, "supplier": supplier}


@app.get("/api/admin/policies")
def admin_list_policies(principal: UserPrincipal = Depends(require_admin_pol)):
    rows = [
        {**p, "required_gate": p["id"] in REQUIRED_POLICY_IDS}
        for p in db.all_policies(principal=principal)
    ]
    return {"policies": rows, "rag_index": rag.index_status()}


@app.post("/api/admin/policies", status_code=201)
def admin_create_policy(
    body: PolicyCreate,
    principal: UserPrincipal = Depends(require_admin_pol),
):
    try:
        created = db.create_policy(
            body.id,
            body.title,
            body.text,
            principal.role,
            classification=body.classification,
        )
    except ValueError as e:
        raise HTTPException(409, str(e))
    return {"policy": created, "rag_index": rag.refresh_index()}


@app.put("/api/admin/policies/{policy_id}")
def admin_update_policy(
    policy_id: str,
    body: PolicyUpdate,
    principal: UserPrincipal = Depends(require_admin_pol),
):
    updated = db.update_policy(
        policy_id,
        body.title,
        body.text,
        principal.role,
        classification=body.classification,
    )
    if updated is None:
        raise HTTPException(404, "Policy not found")
    return {"policy": updated, "rag_index": rag.refresh_index()}


@app.delete("/api/admin/policies/{policy_id}")
def admin_delete_policy(
    policy_id: str,
    principal: UserPrincipal = Depends(require_admin_pol),
):
    deleted = db.delete_policy(policy_id, principal.role)
    if not deleted:
        raise HTTPException(404, "Policy not found")
    return {"deleted": True, "id": policy_id, "rag_index": rag.refresh_index()}


@app.post("/api/admin/rag/refresh")
def admin_refresh_rag(principal: UserPrincipal = Depends(require_admin_pol)):
    return {"rag_index": rag.refresh_index()}


@app.get("/api/admin/export/inventory")
def admin_export_inventory(principal: UserPrincipal = Depends(require_admin_inv)):
    return _csv_response(
        db.all_inventory(principal=principal),
        ["sku", "name", "stock"],
        "inventory.csv",
    )


@app.get("/api/admin/export/suppliers")
def admin_export_suppliers(principal: UserPrincipal = Depends(require_admin_sup)):
    return _csv_response(
        db.all_suppliers(principal=principal),
        ["sku", "supplier", "unit_cents", "lead_days", "capacity", "approved"],
        "suppliers.csv",
    )


@app.post("/api/admin/import/inventory")
def admin_import_inventory(
    body: CsvImportRequest,
    principal: UserPrincipal = Depends(require_admin_inv),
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
    return db.import_inventory_rows(rows, body.mode, principal.role)


@app.post("/api/admin/import/suppliers")
def admin_import_suppliers(
    body: CsvImportRequest,
    principal: UserPrincipal = Depends(require_admin_sup),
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
        return db.import_supplier_rows(rows, body.mode, principal.role)
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.get("/api/admin/audit")
def admin_audit_log(
    limit: int = 100,
    principal: UserPrincipal = Depends(require_admin_audit),
):
    safe_limit = max(1, min(limit, 500))
    return {"audit": db.admin_audit(safe_limit)}


@app.get("/api/admin/security-audit")
def admin_security_audit_log(
    limit: int = 100,
    decision: str | None = None,
    user_id: str | None = None,
    principal: UserPrincipal = Depends(require_admin_audit),
):
    if decision and decision not in {"allow", "deny"}:
        raise HTTPException(422, "decision filter must be 'allow' or 'deny'")
    return {
        "audit": db.query_auth_audit(
            limit=limit,
            principal=principal,
            decision=decision,
            user_id=user_id,
        )
    }


@app.get("/api/admin/users")
def admin_users(principal: UserPrincipal = Depends(require_admin_users)):
    return {"users": db.list_users_public()}


@app.get("/")
def home():
    return FileResponse(db.ROOT / "app/static/index.html")


app.mount("/static", StaticFiles(directory=db.ROOT / "app/static"), name="static")
