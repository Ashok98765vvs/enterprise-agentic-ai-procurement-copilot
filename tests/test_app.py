import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.rag import retrieve
from app.llm import offline_parse, interpret

E={"X-API-Key":"demo-employee"}
B={"X-API-Key":"demo-buyer"}
A={"X-API-Key":"demo-admin"}
BASE={"sku":"V001","quantity":500,"budget_cents":2500000,"deadline_days":7}
@pytest.fixture
def client(tmp_path,monkeypatch):
    monkeypatch.setenv("DB_PATH",str(tmp_path/"demo.db"))
    monkeypatch.setenv("MODEL_MODE","offline")
    monkeypatch.setenv("EMPLOYEE_KEY","demo-employee")
    monkeypatch.setenv("BUYER_KEY","demo-buyer")
    monkeypatch.setenv("ADMIN_KEY","demo-admin")
    with TestClient(app) as c: yield c

def make(c, **kwargs):
    r=c.post("/api/requests",json={**BASE,**kwargs},headers=E)
    assert r.status_code==201,r.text
    return r.json()

def test_happy(client):
    d=make(client)
    assert d["shortage"]==180 and d["recommendation"]["supplier"]=="Atlas Demo"
    assert d["recommendation"]["total_cents"]==1980000
    assert d["status"]=="pending_approval"
    assert d["trace"]==["inventory","supplier","finance","policy_retrieval","validation"]
    assert {"PROC-01","PROC-02","PROC-03"} <= {s["id"] for s in d["citations"]}
    assert not next(o for o in d["candidates"] if o["supplier"]=="Unverified Demo")["eligible"]

@pytest.mark.parametrize("changes,status",[
    ({"quantity":100},"no_purchase"),({"sku":"Z999"},"blocked"),
    ({"budget_cents":1},"blocked"),({"deadline_days":1},"blocked"),
    ({"quantity":5000},"blocked")])
def test_branches(client,changes,status):
    assert make(client,**changes)["status"]==status

@pytest.mark.parametrize("changes",[{"quantity":0},{"quantity":1.5},{"budget_cents":-1},{"deadline_days":0},{"sku":"';DROP"}])
def test_bad_input(client,changes):
    assert client.post("/api/requests",json={**BASE,**changes},headers=E).status_code==422

def test_approval(client):
    d=make(client); url="/api/requests/"+d["id"]+"/decision"
    body={"action":"approve","reason":"Verified"}
    assert client.post(url,json=body,headers=E).status_code==403
    r=client.post(url,json=body,headers=B)
    assert r.status_code==200 and r.json()["status"]=="approved"
    assert "order_created" in r.json()["audit"][-1]["detail"]
    assert client.post(url,json=body,headers=B).status_code==409
    assert client.get("/api/requests/"+d["id"],headers=E).json()["status"]=="approved"

def test_rejection(client):
    d=make(client)
    assert client.post("/api/requests/"+d["id"]+"/decision",headers=B,json={"action":"reject","reason":"Need review"}).json()["status"]=="rejected"

def test_access(client):
    assert client.post("/api/requests",json=BASE).status_code==401
    d=client.post("/api/requests",json=BASE,headers=B).json()
    assert client.get("/api/requests/"+d["id"],headers=E).status_code==404
    assert client.get("/api/requests/"+d["id"],headers=B).status_code==200

def test_policy(client):
    assert retrieve("supplier eligibility")[0]["id"]=="PROC-01"
    d=client.post("/api/policy",headers=E,json={"text":"supplier eligibility"}).json()
    assert "[PROC-01]" in d["answer"]
    assert not retrieve("zzzzxyz")
    assert client.post("/api/policy",headers=E,json={"text":"zzzzxyz"}).json()["sources"]==[]

def test_parse(client):
    d=client.post("/api/interpret",headers=E,json={"text":"We need 500 industrial valves within 7 days. Budget $25,000."})
    assert d.status_code==200 and d.json()["draft"]==BASE
    assert d.json()["review_required"]
    assert client.post("/api/interpret",headers=E,json={"text":"Need valves"}).status_code==422

def test_azure_mock(monkeypatch):
    monkeypatch.setenv("MODEL_MODE","azure")
    monkeypatch.setenv("AZURE_OPENAI_BASE_URL","https://demo.openai.azure.com/openai/v1/")
    monkeypatch.setenv("AZURE_OPENAI_API_KEY","fake")
    monkeypatch.setenv("AZURE_OPENAI_DEPLOYMENT","demo")
    import httpx
    def post(url,**kw):
        assert url.endswith("/openai/v1/chat/completions")
        assert kw["headers"]["api-key"]=="fake"
        assert kw["json"]["model"]=="demo"
        return httpx.Response(200,request=httpx.Request("POST",url),json={"choices":[{"message":{"content":'{"sku":"V001","quantity":500,"budget_cents":2500000,"deadline_days":7}'}}]})
    monkeypatch.setattr(httpx,"post",post)
    assert interpret("example").model_dump()==BASE

def test_health_frontend(client):
    assert client.get("/health").json()["status"]=="ok"
    assert "Procurement Copilot" in client.get("/").text

def test_closed_on_tool_error(client,monkeypatch):
    from app import db
    def fail(sku): raise RuntimeError("synthetic failure")
    monkeypatch.setattr(db,"suppliers",fail)
    assert client.post("/api/requests",json=BASE,headers=E).status_code==503

def test_nonpending_approval(client):
    d=make(client,quantity=100)
    assert client.post("/api/requests/"+d["id"]+"/decision",headers=B,json={"action":"approve","reason":"review"}).status_code==409

def test_ollama_interpret_mock(client,monkeypatch):
    monkeypatch.setenv("MODEL_MODE","ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL","http://host.docker.internal:11434")
    monkeypatch.setenv("OLLAMA_MODEL","qwen2.5:3b")
    import httpx
    def post(url,**kw):
        assert url=="http://host.docker.internal:11434/api/chat"
        assert kw["json"]["model"]=="qwen2.5:3b"
        assert kw["json"]["stream"] is False
        assert "budget_usd" in kw["json"]["format"]["properties"]
        return httpx.Response(200,request=httpx.Request("POST",url),json={"message":{"content":'```json\n{"sku":"V001","quantity":500,"budget_usd":25000,"deadline_days":7}\n```'}})
    monkeypatch.setattr(httpx,"post",post)
    h=client.get("/health").json()
    assert h["mode"]=="ollama" and h["active_model"]=="qwen2.5:3b"
    r=client.post("/api/interpret",headers=E,json={"text":"We need 500 industrial valves within 7 days. Budget $25,000."})
    assert r.status_code==200
    d=r.json()
    assert d["draft"]==BASE and d["active_model"]=="qwen2.5:3b"
    assert d["fallback_used"] is False and isinstance(d["latency_ms"],(int,float))

def test_ollama_interpret_fallback_on_error(client,monkeypatch):
    monkeypatch.setenv("MODEL_MODE","ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL","http://host.docker.internal:11434")
    monkeypatch.setenv("OLLAMA_MODEL","qwen2.5:3b")
    import httpx
    def fail(url,**kw): raise httpx.ConnectError("down")
    monkeypatch.setattr(httpx,"post",fail)
    r=client.post("/api/interpret",headers=E,json={"text":"We need 500 industrial valves within 7 days. Budget $25,000."})
    assert r.status_code==200
    d=r.json()
    assert d["draft"]==BASE and d["fallback_used"] is True
    assert d["active_model"]=="offline-regex-parser" and d["fallback_reason"]

def test_ollama_interpret_fallback_on_bad_schema(client,monkeypatch):
    monkeypatch.setenv("MODEL_MODE","ollama")
    monkeypatch.setenv("OLLAMA_MODEL","qwen2.5:3b")
    import httpx
    def bad(url,**kw):
        return httpx.Response(200,request=httpx.Request("POST",url),json={"message":{"content":'{"sku":"BAD","quantity":-5,"budget_cents":10,"deadline_days":2}'}})
    monkeypatch.setattr(httpx,"post",bad)
    r=client.post("/api/interpret",headers=E,json={"text":"We need 500 industrial valves within 7 days. Budget $25,000."})
    assert r.status_code==200
    d=r.json()
    assert d["draft"]==BASE and d["fallback_used"] is True

def test_ollama_policy_mock_and_fallback(client,monkeypatch):
    monkeypatch.setenv("MODEL_MODE","ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL","http://host.docker.internal:11434")
    monkeypatch.setenv("OLLAMA_MODEL","qwen2.5:3b")
    import httpx
    calls=[]
    def post(url,**kw):
        calls.append(url)
        return httpx.Response(200,request=httpx.Request("POST",url),json={"message":{"content":"Use approved suppliers only [PROC-01] after checking capacity and delivery."}})
    monkeypatch.setattr(httpx,"post",post)
    r=client.post("/api/policy",headers=E,json={"text":"supplier eligibility"}).json()
    assert r["active_model"]=="qwen2.5:3b" and r["fallback_used"] is False
    assert "[PROC-01]" in r["unverified_ai_summary"]
    assert client.post("/api/policy",headers=E,json={"text":"zzzzxyz"}).json()["sources"]==[]
    assert len(calls)==1  # no LLM call when no sources match
    def fail(url,**kw): raise httpx.ConnectError("down")
    monkeypatch.setattr(httpx,"post",fail)
    fb=client.post("/api/policy",headers=E,json={"text":"supplier eligibility"}).json()
    assert fb["unverified_ai_summary"] is None and fb["fallback_used"] is True
    assert fb["active_model"]=="extractive-offline" and "warning" in fb

def test_admin_auth_and_separation_of_duties(client,monkeypatch):
    assert client.get("/api/admin/products").status_code==401
    assert client.get("/api/admin/products",headers=E).status_code==403
    assert client.get("/api/admin/products",headers=B).status_code==403
    assert client.get("/api/admin/products",headers=A).status_code==200
    d=make(client)
    assert client.post("/api/requests/"+d["id"]+"/decision",headers=A,json={"action":"approve","reason":"Admin attempt"}).status_code==403
    monkeypatch.setenv("ADMIN_KEY","demo-employee")
    assert client.get("/api/products",headers=E).status_code==500

def test_admin_product_supplier_crud_and_dynamic_mapping(client,monkeypatch):
    # Create new product dynamically
    r=client.post("/api/admin/products",headers=A,json={"sku":"G001","name":"industrial gearboxes","stock":10})
    assert r.status_code==201
    assert client.post("/api/admin/products",headers=A,json={"sku":"G001","name":"dup","stock":5}).status_code==409
    prods=client.get("/api/products",headers=E).json()["products"]
    assert any(p["sku"]=="G001" for p in prods)
    # Offline parse dynamically recognizes G001
    p=client.post("/api/interpret",headers=E,json={"text":"We need 50 industrial gearboxes within 5 days. Budget $5,000."})
    assert p.status_code==200 and p.json()["draft"]["sku"]=="G001"
    # Ollama prompt dynamically includes G001
    monkeypatch.setenv("MODEL_MODE","ollama")
    import httpx
    seen={}
    def post(url,**kw):
        seen["prompt"]=kw["json"]["messages"][0]["content"]
        return httpx.Response(200,request=httpx.Request("POST",url),json={"message":{"content":'{"sku":"G001","quantity":50,"budget_usd":5000,"deadline_days":5}'}})
    monkeypatch.setattr(httpx,"post",post)
    po=client.post("/api/interpret",headers=E,json={"text":"We need 50 industrial gearboxes within 5 days. Budget $5,000."})
    assert po.status_code==200 and "G001=industrial gearboxes" in seen["prompt"] and po.json()["draft"]["sku"]=="G001"
    monkeypatch.setenv("MODEL_MODE","offline")
    # Update product stock
    assert client.put("/api/admin/products/G001",headers=A,json={"name":"industrial gearboxes","stock":20}).json()["stock"]==20
    # Supplier CRUD + URL-encoded name with space
    s=client.post("/api/admin/suppliers",headers=A,json={"sku":"G001","supplier":"Gear Demo","unit_cents":10000,"lead_days":4,"capacity":100,"approved":True})
    assert s.status_code==201
    assert client.delete("/api/admin/products/G001",headers=A).status_code==409  # referenced by supplier
    su=client.put("/api/admin/suppliers/G001/Gear%20Demo",headers=A,json={"unit_cents":9000,"lead_days":3,"capacity":120,"approved":True})
    assert su.status_code==200 and su.json()["unit_cents"]==9000
    # Procurement workflow picks up new dynamic product + supplier (shortage 50 - 20 = 30 -> $2,700)
    rec=client.post("/api/requests",headers=E,json={"sku":"G001","quantity":50,"budget_cents":500000,"deadline_days":5}).json()
    assert rec["status"]=="pending_approval" and rec["shortage"]==30 and rec["recommendation"]["total_cents"]==270000
    # Cleanup supplier then product
    assert client.delete("/api/admin/suppliers/G001/Gear%20Demo",headers=A).status_code==200
    assert client.delete("/api/admin/products/G001",headers=A).status_code==200
    # Audit captured admin mutations
    events=[a["event"] for a in client.get("/api/admin/audit",headers=A).json()["audit"]]
    assert {"product_created","product_updated","supplier_created","supplier_updated","supplier_deleted","product_deleted"} <= set(events)

def test_admin_csv_import_export_and_atomicity(client):
    inv_csv=client.get("/api/admin/export/inventory",headers=A)
    assert inv_csv.status_code==200 and "V001,industrial valves,320" in inv_csv.text
    sup_csv=client.get("/api/admin/export/suppliers",headers=A)
    assert sup_csv.status_code==200 and "Atlas Demo" in sup_csv.text
    # Bad row rejects whole batch atomically
    bad="sku,name,stock\nH001,hydraulic hoses,40\nbadsku,broken,-1"
    assert client.post("/api/admin/import/inventory",headers=A,json={"csv_text":bad,"mode":"skip"}).status_code==422
    assert not any(p["sku"]=="H001" for p in client.get("/api/admin/products",headers=A).json()["products"])
    # Duplicate SKU within CSV rejected
    dup="sku,name,stock\nH001,hydraulic hoses,40\nH001,hydraulic hoses,50"
    assert client.post("/api/admin/import/inventory",headers=A,json={"csv_text":dup,"mode":"upsert"}).status_code==422
    # Skip mode inserts new, skips existing
    good="sku,name,stock\nV001,industrial valves,999\nH001,hydraulic hoses,40"
    r1=client.post("/api/admin/import/inventory",headers=A,json={"csv_text":good,"mode":"skip"}).json()
    assert r1=={"mode":"skip","inserted":1,"updated":0,"skipped":1,"total":2}
    # Upsert updates existing
    r2=client.post("/api/admin/import/inventory",headers=A,json={"csv_text":good,"mode":"upsert"}).json()
    assert r2=={"mode":"upsert","inserted":0,"updated":2,"skipped":0,"total":2}
    # Supplier CSV import with true/false and skip/upsert
    scsv="sku,supplier,unit_cents,lead_days,capacity,approved\nH001,Hose Co,4500,3,200,true"
    sr=client.post("/api/admin/import/suppliers",headers=A,json={"csv_text":scsv,"mode":"upsert"}).json()
    assert sr["inserted"]==1
    # Unknown SKU rejected atomically
    bad_sup="sku,supplier,unit_cents,lead_days,capacity,approved\nZ999,Ghost,1000,2,50,1"
    assert client.post("/api/admin/import/suppliers",headers=A,json={"csv_text":bad_sup,"mode":"skip"}).status_code==422

def test_admin_policy_crud_refreshes_rag_and_preserves_history(client):
    # Create historical approved request
    orig=make(client)
    client.post("/api/requests/"+orig["id"]+"/decision",headers=B,json={"action":"approve","reason":"Initial approval"})
    # Mutate V001 inventory after approval; historical record snapshot stays intact
    client.put("/api/admin/products/V001",headers=A,json={"name":"industrial valves","stock":0})
    hist=client.get("/api/requests/"+orig["id"],headers=B).json()
    assert hist["status"]=="approved" and hist["inventory"]["stock"]==320
    # Add new policy and confirm immediate RAG refresh
    pc=client.post("/api/admin/policies",headers=A,json={"id":"PROC-04","title":"Hazmat certification","text":"Hazardous material components require verified safety certification before purchase."})
    assert pc.status_code==201 and pc.json()["rag_index"]["count"]==5
    ans=client.post("/api/policy",headers=E,json={"text":"hazmat certification"}).json()
    assert any(s["id"]=="PROC-04" for s in ans["sources"])
    # Update policy text and verify updated retrieval
    pu=client.put("/api/admin/policies/PROC-04",headers=A,json={"title":"Hazmat certification","text":"All offshore cryogenic assemblies require dual engineering inspection."})
    assert pu.status_code==200
    ans2=client.post("/api/policy",headers=E,json={"text":"cryogenic engineering inspection"}).json()
    assert any(s["id"]=="PROC-04" and "cryogenic" in s["text"] for s in ans2["sources"])
    # Delete policy and confirm removed from retrieval
    assert client.delete("/api/admin/policies/PROC-04",headers=A).status_code==200
    ans3=client.post("/api/policy",headers=E,json={"text":"cryogenic engineering inspection"}).json()
    assert not any(s["id"]=="PROC-04" for s in ans3["sources"])
