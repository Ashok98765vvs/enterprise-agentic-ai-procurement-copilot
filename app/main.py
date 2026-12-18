import os, secrets, logging, time
from contextlib import asynccontextmanager
from uuid import uuid4
from fastapi import FastAPI, HTTPException, Header, Depends, Request as HTTPRequest
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from app import db
from app.models import Request, TextRequest, Decision
from app.graph import run
from app.llm import interpret_with_meta, grounded_draft_with_meta, model_info
from app.rag import policy_answer

logging.basicConfig(level=logging.INFO)
log=logging.getLogger("copilot")

@asynccontextmanager
async def lifespan(app):
    db.init()
    yield

app=FastAPI(title="Procurement Copilot | Portfolio demo", lifespan=lifespan)

@app.middleware("http")
async def timing(request: HTTPRequest, call_next):
    started=time.perf_counter()
    response=await call_next(request)
    log.info("%s %s %s %.1fms",request.method,request.url.path,response.status_code,(time.perf_counter()-started)*1000)
    return response

def actor(x_api_key: str = Header(default="")):
    keys=[("employee",os.getenv("EMPLOYEE_KEY","demo-employee")),
          ("buyer",os.getenv("BUYER_KEY","demo-buyer"))]
    for role,key in keys:
        if key and secrets.compare_digest(x_api_key,key):
            return role
    raise HTTPException(401,"Invalid demo API key")

def buyer(role=Depends(actor)):
    if role!="buyer":
        raise HTTPException(403,"Buyer approval permission required")
    return role

@app.get("/health")
def health():
    with db.connect() as c:
        c.execute("SELECT 1 FROM inventory LIMIT 1")
    return {"status": "ok", **model_info()}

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
        raise HTTPException(422, "Unable to interpret request. Enter explicit fields in the form.")

@app.post("/api/requests",status_code=201)
def create(body:Request,role=Depends(actor)):
    try:
        result=run(body)
        rid=str(uuid4())
        db.save(rid,role,result)
        return db.get(rid,role)
    except Exception:
        log.exception("Workflow failed")
        raise HTTPException(503,"Workflow unavailable; no recommendation saved")

@app.get("/api/requests/{rid}")
def read(rid:str,role=Depends(actor)):
    result=db.get(rid,role,role=="buyer")
    if result is None: raise HTTPException(404,"Request not found")
    return result

@app.post("/api/requests/{rid}/decision")
def decision(rid:str,body:Decision,role=Depends(buyer)):
    try:
        result=db.decide(rid,role,body.action,body.reason)
    except ValueError as e:
        raise HTTPException(409,str(e))
    if result is None: raise HTTPException(404,"Request not found")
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

@app.get("/")
def home():
    return FileResponse(db.ROOT/"app/static/index.html")

app.mount("/static",StaticFiles(directory=db.ROOT/"app/static"),name="static")
