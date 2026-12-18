"""LangGraph controlled specialist workflow; tool calls are deterministic.
The LLM is optional and never decides money, policy or approval."""
from typing import TypedDict
from langgraph.graph import StateGraph, START, END
from langchain_core.tools import tool
from app import db
from app.rag import retrieve

class State(TypedDict, total=False):
    request: dict
    inventory: dict | None
    shortage: int
    candidates: list
    recommendation: dict | None
    citations: list
    status: str
    trace: list[str]
    reason: str

@tool
def inventory_tool(sku: str) -> dict | None:
    """Return synthetic inventory by exact SKU."""
    return db.inventory(sku)

@tool
def supplier_tool(sku: str) -> list:
    """Return synthetic supplier offers by SKU."""
    return db.suppliers(sku)

def step(s, name, **updates):
    return {**updates,"trace":[*s.get("trace",[]),name]}

def inventory_agent(s):
    r=s["request"]
    item=inventory_tool.invoke({"sku":r["sku"]})
    if item is None:
        return step(s,"inventory",inventory=None,shortage=0,status="blocked",reason="Unknown product")
    shortage=max(0,r["quantity"]-item["stock"])
    return step(s,"inventory",inventory=item,shortage=shortage)

def route_inventory(s):
    return "finish" if s.get("inventory") is None or s["shortage"]==0 else "supplier"

def supplier_agent(s):
    offers=supplier_tool.invoke({"sku":s["request"]["sku"]})
    return step(s,"supplier",candidates=offers)

def finance_agent(s):
    r=s["request"]; n=s["shortage"]
    candidates=[]
    for o in s["candidates"]:
        cost=o["unit_cents"]*n
        reasons=[]
        if not o["approved"]: reasons.append("unapproved supplier")
        if o["capacity"]<n: reasons.append("capacity")
        if o["lead_days"]>r["deadline_days"]: reasons.append("delivery")
        if cost>r["budget_cents"]: reasons.append("budget")
        candidates.append({**o,"total_cents":cost,"eligible":not reasons,"exclusions":reasons})
    eligible=sorted((o for o in candidates if o["eligible"]),key=lambda x:(x["total_cents"],x["lead_days"],x["supplier"]))
    return step(s,"finance",candidates=candidates,recommendation=eligible[0] if eligible else None)

def policy_agent(s):
    sources=retrieve("procurement purchase approved suppliers budget human approval inventory shortage",4)
    return step(s,"policy_retrieval",citations=sources)

def validate(s):
    r=s["request"]; choice=s.get("recommendation")
    ids={d["id"] for d in s.get("citations",[])}
    required={"PROC-01","PROC-02","PROC-03"}
    safe=choice and choice["approved"] and choice["capacity"]>=s["shortage"] and choice["lead_days"]<=r["deadline_days"] and choice["total_cents"]==choice["unit_cents"]*s["shortage"] and choice["total_cents"]<=r["budget_cents"] and required<=ids
    return step(s,"validation",status="pending_approval" if safe else "blocked",
                recommendation=choice if safe else None,
                reason="Buyer approval required; no order created" if safe else "No compliant offer or missing policy evidence")

def finish(s):
    if s.get("inventory") is None:
        return step(s,"finish")
    return step(s,"finish",status="no_purchase",reason="Inventory sufficient",recommendation=None)

builder=StateGraph(State)
for name,fn in [("inventory",inventory_agent),("supplier",supplier_agent),("finance",finance_agent),("policy",policy_agent),("validate",validate),("finish",finish)]:
    builder.add_node(name,fn)
builder.add_edge(START,"inventory")
builder.add_conditional_edges("inventory",route_inventory,{"finish":"finish","supplier":"supplier"})
for a,b in [("supplier","finance"),("finance","policy"),("policy","validate"),("validate",END),("finish",END)]:
    builder.add_edge(a,b)
workflow=builder.compile()

def run(request):
    return workflow.invoke({"request":request.model_dump(),"trace":[]},config={"recursion_limit":12})
