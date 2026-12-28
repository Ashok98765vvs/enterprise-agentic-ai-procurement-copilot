"""Immutable Zero-Trust security context propagated through agents and tools.

Design guarantees:
- Frozen dataclass with frozenset collections: cannot be mutated in place.
- Built exclusively from server-verified identity (JWT or hashed key lookup).
- Deny-by-default: missing scope always raises AuthorizationError.
- Tool-chain monotonicity: chained tools can only INTERSECT (narrow) scopes,
  never widen them. Tool outputs and LLM text can never alter SecurityContext.
"""
from dataclasses import dataclass
from datetime import datetime, timezone

from app.auth import AuthorizationError, Role, UserPrincipal
from app.logging_utils import current_correlation_id


@dataclass(frozen=True)
class SecurityContext:
    """Trusted, immutable execution context bound to a single authenticated request."""

    user_id: str
    display_name: str
    role: Role
    department: str
    request_id: str
    scopes: frozenset[str]
    allowed_skus: frozenset[str] | None = None
    can_view_unapproved_suppliers: bool = False
    allowed_policy_classifications: frozenset[str] = frozenset({"public"})
    auth_method: str = "unknown"
    token_jti: str | None = None
    issued_at: str = ""

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    def require_scope(self, scope: str, resource: str = "") -> None:
        if scope not in self.scopes:
            detail = f"Scope '{scope}' denied for user '{self.user_id}' (role '{self.role}')"
            if resource:
                detail += f" on {resource}"
            raise AuthorizationError(detail)

    def can_access_sku(self, sku: str) -> bool:
        return self.allowed_skus is None or sku in self.allowed_skus

    def require_sku(self, sku: str) -> None:
        if not self.can_access_sku(sku):
            raise AuthorizationError(
                f"User '{self.user_id}' is not authorized to access SKU '{sku}'"
            )

    def narrow_scopes(self, subset: frozenset[str]) -> "SecurityContext":
        """Return a derived SecurityContext restricted strictly to the intersection."""
        extra = subset - self.scopes
        if extra:
            raise AuthorizationError(
                f"Attempt to expand authorization scopes forbidden: {sorted(extra)}"
            )
        return SecurityContext(
            user_id=self.user_id,
            display_name=self.display_name,
            role=self.role,
            department=self.department,
            request_id=self.request_id,
            scopes=self.scopes & subset,
            allowed_skus=self.allowed_skus,
            can_view_unapproved_suppliers=self.can_view_unapproved_suppliers,
            allowed_policy_classifications=self.allowed_policy_classifications,
            auth_method=self.auth_method,
            token_jti=self.token_jti,
            issued_at=self.issued_at,
        )

    def intersect_with(self, other_scopes: frozenset[str]) -> "SecurityContext":
        """Monotonic intersection used for chained tool calls (never widens)."""
        return SecurityContext(
            user_id=self.user_id,
            display_name=self.display_name,
            role=self.role,
            department=self.department,
            request_id=self.request_id,
            scopes=self.scopes & other_scopes,
            allowed_skus=self.allowed_skus,
            can_view_unapproved_suppliers=self.can_view_unapproved_suppliers,
            allowed_policy_classifications=self.allowed_policy_classifications,
            auth_method=self.auth_method,
            token_jti=self.token_jti,
            issued_at=self.issued_at,
        )

    def to_principal(self) -> UserPrincipal:
        """Convert to immutable UserPrincipal for data-layer SQL filtering."""
        return UserPrincipal(
            user_id=self.user_id,
            display_name=self.display_name,
            role=self.role,
            department=self.department,
            allowed_skus=self.allowed_skus,
            can_view_unapproved_suppliers=self.can_view_unapproved_suppliers,
            allowed_policy_classifications=self.allowed_policy_classifications,
            permissions=self.scopes,
        )

    def to_audit_dict(self) -> dict:
        """Safe metadata for audit logs (never includes raw credentials or tokens)."""
        return {
            "user_id": self.user_id,
            "role": self.role,
            "request_id": self.request_id,
            "auth_method": self.auth_method,
            "scope_count": len(self.scopes),
            "token_jti": self.token_jti,
        }


def from_principal(
    principal: UserPrincipal,
    *,
    request_id: str | None = None,
    auth_method: str = "api_key",
    token_jti: str | None = None,
) -> SecurityContext:
    """Create a trusted immutable SecurityContext from a server-verified principal."""
    return SecurityContext(
        user_id=principal.user_id,
        display_name=principal.display_name,
        role=principal.role,
        department=principal.department,
        request_id=request_id or current_correlation_id(),
        scopes=frozenset(principal.permissions),
        allowed_skus=principal.allowed_skus,
        can_view_unapproved_suppliers=principal.can_view_unapproved_suppliers,
        allowed_policy_classifications=frozenset(principal.allowed_policy_classifications),
        auth_method=auth_method,
        token_jti=token_jti,
        issued_at=datetime.now(timezone.utc).isoformat(),
    )
