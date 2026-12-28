"""Authorized tool-execution layer enforcing Zero-Trust SecurityContext and schemas.

Every tool call passes through execute_tool(), which guarantees:
1. Tool name is in the strict static allow-list (NO PO creation, NO raw SQL).
2. Arguments match a strict Pydantic schema (extra="forbid").
3. Caller's immutable SecurityContext holds the required scope (deny-by-default).
4. Chained tool calls can ONLY intersect (narrow) scopes — never widen them.
5. Tool outputs are sanitized so they cannot inject permission/role overrides.
6. Every allow/deny decision is recorded in the tamper-evident hash-chained audit log.
"""
from contextvars import ContextVar
from typing import Any, Callable

from pydantic import BaseModel, ConfigDict, Field

from app import db
from app.auth import (
    INVENTORY_READ,
    POLICY_READ,
    SUPPLIER_READ,
    AuthorizationError,
    UserPrincipal,
)
from app.logging_utils import current_correlation_id
from app.security import sanitize_tool_output
from app.security_context import SecurityContext, from_principal

# Tracks active effective scopes across nested/chained tool invocations.
_active_chain_scopes: ContextVar[frozenset[str] | None] = ContextVar(
    "active_chain_scopes", default=None
)


class UnauthorizedToolError(AuthorizationError):
    """Raised when a caller or agent attempts to invoke a disallowed/unknown tool."""


class InventoryLookupArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sku: str = Field(min_length=1, max_length=32)


class SupplierLookupArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sku: str = Field(min_length=1, max_length=32)


class PolicyLookupArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _normalize_context(
    caller: SecurityContext | UserPrincipal,
    correlation_id: str | None,
) -> SecurityContext:
    if isinstance(caller, SecurityContext):
        ctx = caller
    else:
        ctx = from_principal(
            caller,
            request_id=correlation_id or current_correlation_id(),
            auth_method="api_key",
        )
    # Enforce monotonic scope intersection for chained tool invocations.
    parent_scopes = _active_chain_scopes.get()
    if parent_scopes is not None:
        return ctx.intersect_with(parent_scopes)
    return ctx


def _tool_inventory_lookup(args: InventoryLookupArgs, ctx: SecurityContext) -> dict | None:
    sku = args.sku.strip().upper()
    if not sku:
        raise ValueError("inventory_lookup requires a non-empty SKU")
    ctx.require_sku(sku)
    return db.inventory(sku, principal=ctx.to_principal())


def _tool_supplier_lookup(args: SupplierLookupArgs, ctx: SecurityContext) -> list[dict]:
    sku = args.sku.strip().upper()
    if not sku:
        raise ValueError("supplier_lookup requires a non-empty SKU")
    ctx.require_sku(sku)
    return db.suppliers(sku, principal=ctx.to_principal())


def _tool_policy_lookup(args: PolicyLookupArgs, ctx: SecurityContext) -> list[dict]:
    return db.all_policies(principal=ctx.to_principal())


# Strict static allow-list: explicitly NO create_purchase_order, execute_po,
# update_inventory, send_payment, or raw_sql tools exist.
AUTHORIZED_TOOLS: dict[
    str,
    tuple[str, type[BaseModel], Callable[[Any, SecurityContext], Any]],
] = {
    "inventory_lookup": (INVENTORY_READ, InventoryLookupArgs, _tool_inventory_lookup),
    "supplier_lookup": (SUPPLIER_READ, SupplierLookupArgs, _tool_supplier_lookup),
    "policy_lookup": (POLICY_READ, PolicyLookupArgs, _tool_policy_lookup),
}


def list_authorized_tools(caller: SecurityContext | UserPrincipal) -> list[str]:
    """Return tool names available to the given principal or security context."""
    ctx = _normalize_context(caller, None)
    return sorted(
        name
        for name, (perm, _, _) in AUTHORIZED_TOOLS.items()
        if ctx.has_scope(perm)
    )


def execute_tool(
    tool_name: str,
    args: dict,
    caller: SecurityContext | UserPrincipal,
    *,
    correlation_id: str | None = None,
    agent_name: str = "workflow",
) -> Any:
    """Execute an allow-listed tool under immutable Zero-Trust SecurityContext."""
    ctx = _normalize_context(caller, correlation_id)
    cid = correlation_id or ctx.request_id or current_correlation_id()
    resource = f"tool:{tool_name}"
    if isinstance(args, dict) and args.get("sku"):
        resource = f"tool:{tool_name}:{str(args.get('sku')).upper()}"

    entry = AUTHORIZED_TOOLS.get(tool_name)
    if entry is None:
        db.record_auth_audit(
            correlation_id=cid,
            user_id=ctx.user_id,
            role=ctx.role,
            agent_name=agent_name,
            tool_name=tool_name,
            action="tool_execute",
            resource=resource,
            decision="deny",
            reason=f"Tool '{tool_name}' is not in the authorized tool registry",
            detail={"tool": tool_name, "auth_method": ctx.auth_method},
        )
        raise UnauthorizedToolError(
            f"Tool '{tool_name}' is not authorized or does not exist"
        )

    required_perm, arg_schema, handler = entry
    if not ctx.has_scope(required_perm):
        reason = f"Missing permission '{required_perm}' for tool '{tool_name}'"
        db.record_auth_audit(
            correlation_id=cid,
            user_id=ctx.user_id,
            role=ctx.role,
            agent_name=agent_name,
            tool_name=tool_name,
            action="tool_execute",
            resource=resource,
            decision="deny",
            reason=reason,
            detail={
                "tool": tool_name,
                "required_permission": required_perm,
                "auth_method": ctx.auth_method,
            },
        )
        raise AuthorizationError(reason)

    try:
        validated_args = arg_schema.model_validate(args or {})
    except Exception as exc:
        reason = f"Invalid tool arguments for '{tool_name}': {type(exc).__name__}"
        db.record_auth_audit(
            correlation_id=cid,
            user_id=ctx.user_id,
            role=ctx.role,
            agent_name=agent_name,
            tool_name=tool_name,
            action="tool_execute",
            resource=resource,
            decision="deny",
            reason=reason,
            detail={"tool": tool_name},
        )
        raise ValueError(reason) from exc

    # Lock child-call scopes monotonically so chained tools cannot escalate.
    scope_tok = _active_chain_scopes.set(ctx.scopes)
    try:
        raw_result = handler(validated_args, ctx)
    except AuthorizationError as exc:
        db.record_auth_audit(
            correlation_id=cid,
            user_id=ctx.user_id,
            role=ctx.role,
            agent_name=agent_name,
            tool_name=tool_name,
            action="tool_execute",
            resource=resource,
            decision="deny",
            reason=str(exc),
            detail={"tool": tool_name, "auth_method": ctx.auth_method},
        )
        raise
    finally:
        _active_chain_scopes.reset(scope_tok)

    sanitized_result = sanitize_tool_output(raw_result)
    db.record_auth_audit(
        correlation_id=cid,
        user_id=ctx.user_id,
        role=ctx.role,
        agent_name=agent_name,
        tool_name=tool_name,
        action="tool_execute",
        resource=resource,
        decision="allow",
        reason="authorized",
        detail={"tool": tool_name, "auth_method": ctx.auth_method},
    )
    return sanitized_result
