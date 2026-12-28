"""Authorized tool-execution layer enforcing per-user RBAC and audit logging.

Every tool call passes through execute_tool(), which checks:
1. Tool name is in the strict static allow-list (NO PO creation, NO raw SQL).
2. Requesting UserPrincipal holds the required permission.
3. SKU / row-level permissions are enforced BEFORE SQL execution AND inside SQL.
4. Every allow/deny decision is recorded in the authorization audit log.
"""
from typing import Any, Callable

from app import db
from app.auth import (
    INVENTORY_READ,
    POLICY_READ,
    SUPPLIER_READ,
    AuthorizationError,
    UserPrincipal,
)
from app.logging_utils import current_correlation_id


class UnauthorizedToolError(AuthorizationError):
    """Raised when a caller or agent attempts to invoke a disallowed/unknown tool."""


def _tool_inventory_lookup(args: dict, principal: UserPrincipal) -> dict | None:
    sku = str(args.get("sku", "")).strip().upper()
    if not sku:
        raise ValueError("inventory_lookup requires a non-empty SKU")
    principal.require_sku(sku)
    return db.inventory(sku, principal=principal)


def _tool_supplier_lookup(args: dict, principal: UserPrincipal) -> list[dict]:
    sku = str(args.get("sku", "")).strip().upper()
    if not sku:
        raise ValueError("supplier_lookup requires a non-empty SKU")
    principal.require_sku(sku)
    return db.suppliers(sku, principal=principal)


def _tool_policy_lookup(args: dict, principal: UserPrincipal) -> list[dict]:
    return db.all_policies(principal=principal)


# Strict static allow-list: explicitly NO create_purchase_order, execute_po,
# update_inventory, send_payment, or raw_sql tools exist.
AUTHORIZED_TOOLS: dict[str, tuple[str, Callable[[dict, UserPrincipal], Any]]] = {
    "inventory_lookup": (INVENTORY_READ, _tool_inventory_lookup),
    "supplier_lookup": (SUPPLIER_READ, _tool_supplier_lookup),
    "policy_lookup": (POLICY_READ, _tool_policy_lookup),
}


def list_authorized_tools(principal: UserPrincipal) -> list[str]:
    """Return tool names available to the given principal."""
    return sorted(
        name
        for name, (perm, _) in AUTHORIZED_TOOLS.items()
        if principal.has_permission(perm)
    )


def execute_tool(
    tool_name: str,
    args: dict,
    principal: UserPrincipal,
    *,
    correlation_id: str | None = None,
) -> Any:
    """Execute an allow-listed tool under strict per-user RBAC with audit logging."""
    cid = correlation_id or current_correlation_id()
    resource = f"tool:{tool_name}"
    if isinstance(args, dict) and args.get("sku"):
        resource = f"tool:{tool_name}:{str(args.get('sku')).upper()}"

    entry = AUTHORIZED_TOOLS.get(tool_name)
    if entry is None:
        db.record_auth_audit(
            correlation_id=cid,
            user_id=principal.user_id,
            role=principal.role,
            action="tool_execute",
            resource=resource,
            decision="deny",
            reason=f"Tool '{tool_name}' is not in the authorized tool registry",
            detail={"tool": tool_name},
        )
        raise UnauthorizedToolError(
            f"Tool '{tool_name}' is not authorized or does not exist"
        )

    required_perm, handler = entry
    if not principal.has_permission(required_perm):
        reason = f"Missing permission '{required_perm}' for tool '{tool_name}'"
        db.record_auth_audit(
            correlation_id=cid,
            user_id=principal.user_id,
            role=principal.role,
            action="tool_execute",
            resource=resource,
            decision="deny",
            reason=reason,
            detail={"tool": tool_name, "required_permission": required_perm},
        )
        raise AuthorizationError(reason)

    try:
        result = handler(args or {}, principal)
    except AuthorizationError as exc:
        db.record_auth_audit(
            correlation_id=cid,
            user_id=principal.user_id,
            role=principal.role,
            action="tool_execute",
            resource=resource,
            decision="deny",
            reason=str(exc),
            detail={"tool": tool_name},
        )
        raise

    db.record_auth_audit(
        correlation_id=cid,
        user_id=principal.user_id,
        role=principal.role,
        action="tool_execute",
        resource=resource,
        decision="allow",
        reason="authorized",
        detail={"tool": tool_name},
    )
    return result
