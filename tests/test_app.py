import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.rag import retrieve
from app.llm import offline_parse, interpret

E={"X-API-Key":"demo-employee"}
B={"X-API-Key":"demo-buyer"}
BASE={"sku":"V001","quantity":500,"budget_cents":2500000,"deadline_days":7}
@pytest.fixture
def client(tmp_path,monkeypatch):
    monkeypatch.setenv("DB_PATH",str(tmp_path/"demo.db"))
    monkeypatch.setenv("MODEL_MODE","offline")
    monkeypatch.setenv("EMPLOYEE_KEY","demo-employee")
    monkeypatch.setenv("BUYER_KEY","demo-buyer")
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
        return httpx.Response(200,request=httpx.Request("POST",url),json={"message":{"content":"Use approved suppliers only [PROC-01] with buyer approval [PROC-02]."}})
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
