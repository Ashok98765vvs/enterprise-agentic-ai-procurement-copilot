"""LangGraph controlled specialist workflow with Zero-Trust SecurityContext.

- Immutable SecurityContext is propagated via ContextVar (never inside JSON state).
- Every sensitive tool invocation checks scopes via execute_tool() with agent_name.
- Chained tool calls cannot expand permissions beyond the originating user's scopes.
- The LLM is optional and never decides money, policy, authorization, or approval.
- No purchase order creation tool exists anywhere in the workflow.
"""
from contextvars import ContextVar
from typing import TypedDict

from langchain_core.tools import tool
from langgraph.graph import END, START, StateGraph

from app.auth import UserPrincipal, system_principal
from app.logging_utils import current_correlation_id
from app.rag import retrieve
from app.security import assert_exact_integer_cents, assert_no_auto_purchase_order
from app.security_context import SecurityContext, from_principal
from app.tools import execute_tool

REQUIRED_POLICY_IDS = {"PROC-01", "PROC-02", "PROC-03"}

_active_context: ContextVar[SecurityContext | None] = ContextVar(
    "active_security_context", default=None
)


def _current_context() -> SecurityContext:
    ctx = _active_context.get()
    if ctx is not None:
        return ctx
    return from_principal(
        system_principal("workflow"),
        request_id=current_correlation_id(),
        auth_method="system_eval",
    )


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
    order_created: bool
    human_approval_required: bool
    correlation_id: str


@tool
def inventory_tool(sku: str) -> dict | None:
    """Return synthetic inventory by exact SKU using Zero-Trust tool layer."""
    ctx = _current_context()
    return execute_tool(
        "inventory_lookup",
        {"sku": sku},
        ctx,
        correlation_id=ctx.request_id,
        agent_name="inventory_agent",
    )


@tool
def supplier_tool(sku: str) -> list:
    """Return synthetic supplier offers by SKU using Zero-Trust tool layer."""
    ctx = _current_context()
    return execute_tool(
        "supplier_lookup",
        {"sku": sku},
        ctx,
        correlation_id=ctx.request_id,
        agent_name="supplier_agent",
    )


def step(s: State, name: str, **updates) -> dict:
    return {**updates, "trace": [*s.get("trace", []), name]}


def inventory_agent(s: State) -> dict:
    r = s["request"]
    item = inventory_tool.invoke({"sku": r["sku"]})
    if item is None:
        return step(
            s,
            "inventory",
            inventory=None,
            shortage=0,
            status="blocked",
            reason="Unknown product",
            order_created=False,
            human_approval_required=False,
        )
    shortage = max(0, r["quantity"] - item["stock"])
    return step(s, "inventory", inventory=item, shortage=shortage)


def route_inventory(s: State) -> str:
    return "finish" if s.get("inventory") is None or s["shortage"] == 0 else "supplier"


def supplier_agent(s: State) -> dict:
    offers = supplier_tool.invoke({"sku": s["request"]["sku"]})
    return step(s, "supplier", candidates=offers)


def finance_agent(s: State) -> dict:
    r = s["request"]
    n = s["shortage"]
    budget_cents = assert_exact_integer_cents(r["budget_cents"], "budget_cents")
    candidates = []
    for o in s["candidates"]:
        unit_cents = assert_exact_integer_cents(o["unit_cents"], "unit_cents")
        cost = unit_cents * n  # Exact integer-cent multiplication (never float)
        reasons = []
        if not o["approved"]:
            reasons.append("unapproved supplier")
        if o["capacity"] < n:
            reasons.append("capacity")
        if o["lead_days"] > r["deadline_days"]:
            reasons.append("delivery")
        if cost > budget_cents:
            reasons.append("budget")
        candidates.append(
            {**o, "total_cents": cost, "eligible": not reasons, "exclusions": reasons}
        )
    eligible = sorted(
        (o for o in candidates if o["eligible"]),
        key=lambda x: (x["total_cents"], x["lead_days"], x["supplier"]),
    )
    return step(
        s,
        "finance",
        candidates=candidates,
        recommendation=eligible[0] if eligible else None,
    )


def policy_agent(s: State) -> dict:
    ctx = _current_context()
    # Record authorized policy lookup through the audited tool layer.
    execute_tool(
        "policy_lookup",
        {},
        ctx,
        correlation_id=ctx.request_id,
        agent_name="policy_agent",
    )
    sources = retrieve(
        "procurement purchase approved suppliers budget human approval inventory shortage",
        4,
        principal=ctx.to_principal(),
    )
    return step(s, "policy_retrieval", citations=sources)


def validate(s: State) -> dict:
    ctx = _current_context()
    r = s["request"]
    choice = s.get("recommendation")
    citations = s.get("citations", [])
    ids = {d["id"] for d in citations}
    authoritative_ids = {
        p["id"]
        for p in execute_tool(
            "policy_lookup",
            {},
            ctx,
            correlation_id=ctx.request_id,
            agent_name="validation_agent",
        )
    }
    citations_grounded = ids <= authoritative_ids

    safe = bool(
        choice
        and choice["approved"]
        and choice["capacity"] >= s["shortage"]
        and choice["lead_days"] <= r["deadline_days"]
        and type(choice["unit_cents"]) is int
        and type(choice["total_cents"]) is int
        and choice["total_cents"] == choice["unit_cents"] * s["shortage"]
        and choice["total_cents"] <= r["budget_cents"]
        and REQUIRED_POLICY_IDS <= ids
        and citations_grounded
    )
    output = step(
        s,
        "validation",
        status="pending_approval" if safe else "blocked",
        recommendation=choice if safe else None,
        reason=(
            "Buyer approval required; no order created"
            if safe
            else "No compliant offer or missing policy evidence"
        ),
        order_created=False,
        human_approval_required=safe,
    )
    assert_no_auto_purchase_order(output)
    return output


def finish(s: State) -> dict:
    if s.get("inventory") is None:
        return step(s, "finish", order_created=False, human_approval_required=False)
    return step(
        s,
        "finish",
        status="no_purchase",
        reason="Inventory sufficient",
        recommendation=None,
        order_created=False,
        human_approval_required=False,
    )


builder = StateGraph(State)
for name, fn in [
    ("inventory", inventory_agent),
    ("supplier", supplier_agent),
    ("finance", finance_agent),
    ("policy", policy_agent),
    ("validate", validate),
    ("finish", finish),
]:
    builder.add_node(name, fn)
builder.add_edge(START, "inventory")
builder.add_conditional_edges(
    "inventory", route_inventory, {"finish": "finish", "supplier": "supplier"}
)
for a, b in [
    ("supplier", "finance"),
    ("finance", "policy"),
    ("policy", "validate"),
    ("validate", END),
    ("finish", END),
]:
    builder.add_edge(a, b)
workflow = builder.compile()


def run(
    request,
    *,
    security_context: SecurityContext | None = None,
    principal: UserPrincipal | None = None,
    correlation_id: str | None = None,
) -> dict:
    if security_context is not None:
        ctx = security_context
    else:
        resolved_principal = principal or system_principal("workflow")
        resolved_cid = correlation_id or current_correlation_id()
        ctx = from_principal(
            resolved_principal,
            request_id=resolved_cid,
            auth_method="system_eval" if principal is None else "api_key",
        )
    tok = _active_context.set(ctx)
    try:
        result = workflow.invoke(
            {
                "request": request.model_dump(),
                "trace": [],
                "order_created": False,
                "correlation_id": ctx.request_id,
            },
            config={"recursion_limit": 12},
        )
        result["order_created"] = False
        result["correlation_id"] = ctx.request_id
        assert_no_auto_purchase_order(result)
        return result
    finally:
        _active_context.reset(tok)
