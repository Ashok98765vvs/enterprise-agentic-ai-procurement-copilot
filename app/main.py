import csv
import io
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Request as HTTPRequest
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError

from app import db, rag
from app.graph import run
from app.llm import grounded_draft_with_meta, interpret_with_meta, model_info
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

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("copilot")

REQUIRED_POLICY_IDS = {"PROC-01", "PROC-02", "PROC-03"}


@asynccontextmanager
async def lifespan(app):
    db.init()
    rag.refresh_index()
    yield


app = FastAPI(title="Procurement Copilot | Portfolio demo", lifespan=lifespan)


@app.middleware("http")
async def timing(request: HTTPRequest, call_next):
    started = time.perf_counter()
    response = await call_next(request)
    log.info(
        "%s %s %s %.1fms",
        request.method,
        request.url.path,
        response.status_code,
        (time.perf_counter() - started) * 1000,
    )
    return response


def actor(x_api_key: str = Header(default="")):
    keys = [
        ("employee", os.getenv("EMPLOYEE_KEY", "demo-employee")),
        ("buyer", os.getenv("BUYER_KEY", "demo-buyer")),
        ("admin", os.getenv("ADMIN_KEY", "demo-admin")),
    ]
    configured = [k for _, k in keys if k]
    if len(set(configured)) != len(configured):
        raise HTTPException(500, "Role API keys must be distinct")
    for role, key in keys:
        if key and secrets.compare_digest(x_api_key, key):
            return role
    raise HTTPException(401, "Invalid demo API key")


def buyer(role=Depends(actor)):
    if role != "buyer":
        raise HTTPException(403, "Buyer approval permission required")
    return role


def admin(role=Depends(actor)):
    if role != "admin":
        raise HTTPException(403, "Administrator permission required")
    return role


def _parse_bool(raw: str) -> bool:
    v = (raw or "").strip().lower()
    if v in {"1", "true", "yes"}:
        return True
    if v in {"0", "false", "no"}:
        return False
    raise ValueError(f"Invalid boolean '{raw}' (use 1/0 or true/false)")


def _parse_int(raw: str, field: str) -> int:
    s = (raw or "").strip()
    if not s or (s.startswith("-") and not s[1:].isdigit()) or (not s.startswith("-") and not s.isdigit()):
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
    return {"status": "ok", **model_info()}


@app.get("/api/products")
def list_products(role=Depends(actor)):
    return {"products": db.all_inventory()}


@app.post("/api/interpret")
def parse(body: TextRequest, role=Depends(actor)):
    try:
        result = interpret_with_meta(body.text)
        return {
            "draft": result["draft"].model_dump(),
            "review_required": True,
            "mode": result["mode"],
            "active_model": result["active_model"],
            "latency_ms": result["latency_ms"],
            "fallback_used": result["fallback_used"],
            "fallback_reason": result["fallback_reason"],
        }
    except Exception:
        log.warning("Interpretation failed (input or provider)")
        raise HTTPException(
            422, "Unable to interpret request. Enter explicit fields in the form."
        )


@app.post("/api/requests", status_code=201)
def create(body: Request, role=Depends(actor)):
    try:
        result = run(body)
        rid = str(uuid4())
        db.save(rid, role, result)
        return db.get(rid, role)
    except Exception:
        log.exception("Workflow failed")
        raise HTTPException(503, "Workflow unavailable; no recommendation saved")


@app.get("/api/requests/{rid}")
def read(rid: str, role=Depends(actor)):
    result = db.get(rid, role, role == "buyer")
    if result is None:
        raise HTTPException(404, "Request not found")
    return result


@app.post("/api/requests/{rid}/decision")
def decision(rid: str, body: Decision, role=Depends(buyer)):
    try:
        result = db.decide(rid, role, body.action, body.reason)
    except ValueError as e:
        raise HTTPException(409, str(e))
    if result is None:
        raise HTTPException(404, "Request not found")
    return result


@app.post("/api/policy")
def policy(body: TextRequest, role=Depends(actor)):
    result = policy_answer(body.text)
    draft = grounded_draft_with_meta(body.text, result["sources"])
    result["unverified_ai_summary"] = draft["summary"]
    result["model_mode"] = draft["mode"]
    result["active_model"] = draft["active_model"]
    result["latency_ms"] = draft["latency_ms"]
    result["fallback_used"] = draft["fallback_used"]
    result["fallback_reason"] = draft["fallback_reason"]
    if draft["warning"]:
        result["warning"] = draft["warning"]
    return result


# --- Administrator CRUD & Governance Endpoints ---


@app.get("/api/admin/products")
def admin_list_products(role=Depends(admin)):
    return {"products": db.all_inventory()}


@app.post("/api/admin/products", status_code=201)
def admin_create_product(body: ProductCreate, role=Depends(admin)):
    try:
        return db.create_product(body.sku, body.name, body.stock, role)
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.put("/api/admin/products/{sku}")
def admin_update_product(sku: str, body: ProductUpdate, role=Depends(admin)):
    updated = db.update_product(sku, body.name, body.stock, role)
    if updated is None:
        raise HTTPException(404, "Product not found")
    return updated


@app.delete("/api/admin/products/{sku}")
def admin_delete_product(sku: str, role=Depends(admin)):
    try:
        deleted = db.delete_product(sku, role)
    except ValueError as e:
        raise HTTPException(409, str(e))
    if not deleted:
        raise HTTPException(404, "Product not found")
    return {"deleted": True, "sku": sku}


@app.get("/api/admin/suppliers")
def admin_list_suppliers(role=Depends(admin)):
    return {"suppliers": db.all_suppliers()}


@app.post("/api/admin/suppliers", status_code=201)
def admin_create_supplier(body: SupplierCreate, role=Depends(admin)):
    try:
        return db.create_supplier(
            body.sku,
            body.supplier,
            body.unit_cents,
            body.lead_days,
            body.capacity,
            body.approved,
            role,
        )
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.put("/api/admin/suppliers/{sku}/{supplier}")
def admin_update_supplier(
    sku: str, supplier: str, body: SupplierUpdate, role=Depends(admin)
):
    updated = db.update_supplier(
        sku,
        supplier,
        body.unit_cents,
        body.lead_days,
        body.capacity,
        body.approved,
        role,
    )
    if updated is None:
        raise HTTPException(404, "Supplier offer not found")
    return updated


@app.delete("/api/admin/suppliers/{sku}/{supplier}")
def admin_delete_supplier(sku: str, supplier: str, role=Depends(admin)):
    deleted = db.delete_supplier(sku, supplier, role)
    if not deleted:
        raise HTTPException(404, "Supplier offer not found")
    return {"deleted": True, "sku": sku, "supplier": supplier}


@app.get("/api/admin/policies")
def admin_list_policies(role=Depends(admin)):
    rows = [
        {**p, "required_gate": p["id"] in REQUIRED_POLICY_IDS}
        for p in db.all_policies()
    ]
    return {"policies": rows, "rag_index": rag.index_status()}


@app.post("/api/admin/policies", status_code=201)
def admin_create_policy(body: PolicyCreate, role=Depends(admin)):
    try:
        created = db.create_policy(body.id, body.title, body.text, role)
    except ValueError as e:
        raise HTTPException(409, str(e))
    return {"policy": created, "rag_index": rag.refresh_index()}


@app.put("/api/admin/policies/{policy_id}")
def admin_update_policy(policy_id: str, body: PolicyUpdate, role=Depends(admin)):
    updated = db.update_policy(policy_id, body.title, body.text, role)
    if updated is None:
        raise HTTPException(404, "Policy not found")
    return {"policy": updated, "rag_index": rag.refresh_index()}


@app.delete("/api/admin/policies/{policy_id}")
def admin_delete_policy(policy_id: str, role=Depends(admin)):
    deleted = db.delete_policy(policy_id, role)
    if not deleted:
        raise HTTPException(404, "Policy not found")
    return {"deleted": True, "id": policy_id, "rag_index": rag.refresh_index()}


@app.post("/api/admin/rag/refresh")
def admin_refresh_rag(role=Depends(admin)):
    return {"rag_index": rag.refresh_index()}


@app.get("/api/admin/export/inventory")
def admin_export_inventory(role=Depends(admin)):
    return _csv_response(db.all_inventory(), ["sku", "name", "stock"], "inventory.csv")


@app.get("/api/admin/export/suppliers")
def admin_export_suppliers(role=Depends(admin)):
    return _csv_response(
        db.all_suppliers(),
        ["sku", "supplier", "unit_cents", "lead_days", "capacity", "approved"],
        "suppliers.csv",
    )


@app.post("/api/admin/import/inventory")
def admin_import_inventory(body: CsvImportRequest, role=Depends(admin)):
    reader = csv.DictReader(io.StringIO(body.csv_text.strip()))
    required = {"sku", "name", "stock"}
    if not reader.fieldnames or not required.issubset({f.strip() for f in reader.fieldnames}):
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
        raise HTTPException(422, {"message": "CSV validation failed; no rows imported", "errors": errors})
    if not rows:
        raise HTTPException(422, "CSV contains no data rows")
    return db.import_inventory_rows(rows, body.mode, role)


@app.post("/api/admin/import/suppliers")
def admin_import_suppliers(body: CsvImportRequest, role=Depends(admin)):
    reader = csv.DictReader(io.StringIO(body.csv_text.strip()))
    required = {"sku", "supplier", "unit_cents", "lead_days", "capacity", "approved"}
    if not reader.fieldnames or not required.issubset({f.strip() for f in reader.fieldnames}):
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
        raise HTTPException(422, {"message": "CSV validation failed; no rows imported", "errors": errors})
    if not rows:
        raise HTTPException(422, "CSV contains no data rows")
    try:
        return db.import_supplier_rows(rows, body.mode, role)
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.get("/api/admin/audit")
def admin_audit_log(limit: int = 100, role=Depends(admin)):
    safe_limit = max(1, min(limit, 500))
    return {"audit": db.admin_audit(safe_limit)}


@app.get("/")
def home():
    return FileResponse(db.ROOT / "app/static/index.html")


app.mount("/static", StaticFiles(directory=db.ROOT / "app/static"), name="static")
