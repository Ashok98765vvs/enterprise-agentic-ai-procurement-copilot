"""Per-user RBAC identity, permission matrix, and key verification.

Security model:
- Roles are strictly server-side: employee, buyer, finance, admin.
- Client-supplied headers (e.g., X-Role, X-User-Id), JSON fields, or LLM text
  are NEVER trusted for identity or authorization.
- API keys are stored only as SHA-256 hashes in SQLite and compared using
  secrets.compare_digest. This is an offline-first demo mechanism; enterprise
  deployments should replace static keys with OIDC / Entra ID JWTs.
"""
import hashlib
import os
import secrets
from dataclasses import dataclass
from typing import Literal

Role = Literal["employee", "buyer", "finance", "admin"]

# Granular permissions enforced at API, tool-execution, and SQL layers.
INVENTORY_READ = "inventory:read"
INVENTORY_READ_ALL = "inventory:read_all"
INVENTORY_WRITE = "inventory:write"
SUPPLIER_READ = "supplier:read"
SUPPLIER_READ_ALL = "supplier:read_all"
SUPPLIER_WRITE = "supplier:write"
POLICY_READ = "policy:read"
POLICY_WRITE = "policy:write"
REQUEST_CREATE = "request:create"
REQUEST_READ_OWN = "request:read_own"
REQUEST_READ_ALL = "request:read_all"
DECISION_APPROVE = "decision:approve"
FINANCE_READ = "finance:read"
AUDIT_READ_FINANCE = "audit:read_finance"
AUDIT_READ_ALL = "audit:read_all"
USER_READ = "user:read"

ROLE_PERMISSIONS: dict[Role, frozenset[str]] = {
    "employee": frozenset(
        {
            INVENTORY_READ,
            SUPPLIER_READ,
            POLICY_READ,
            REQUEST_CREATE,
            REQUEST_READ_OWN,
        }
    ),
    "buyer": frozenset(
        {
            INVENTORY_READ,
            INVENTORY_READ_ALL,
            SUPPLIER_READ,
            SUPPLIER_READ_ALL,
            POLICY_READ,
            REQUEST_CREATE,
            REQUEST_READ_OWN,
            REQUEST_READ_ALL,
            DECISION_APPROVE,
        }
    ),
    "finance": frozenset(
        {
            INVENTORY_READ,
            INVENTORY_READ_ALL,
            SUPPLIER_READ,
            SUPPLIER_READ_ALL,
            POLICY_READ,
            REQUEST_READ_OWN,
            REQUEST_READ_ALL,
            FINANCE_READ,
            AUDIT_READ_FINANCE,
        }
    ),
    "admin": frozenset(
        {
            INVENTORY_READ,
            INVENTORY_READ_ALL,
            INVENTORY_WRITE,
            SUPPLIER_READ,
            SUPPLIER_READ_ALL,
            SUPPLIER_WRITE,
            POLICY_READ,
            POLICY_WRITE,
            REQUEST_READ_OWN,
            AUDIT_READ_ALL,
            USER_READ,
        }
    ),
}

POLICY_CLASSIFICATIONS_BY_ROLE: dict[Role, frozenset[str]] = {
    "employee": frozenset({"public"}),
    "buyer": frozenset({"public", "procurement"}),
    "finance": frozenset({"public", "finance"}),
    "admin": frozenset({"public", "procurement", "finance", "internal"}),
}

VALID_POLICY_CLASSIFICATIONS = frozenset({"public", "procurement", "finance", "internal"})


class ConfigurationError(RuntimeError):
    """Raised when server-side role credentials are misconfigured (e.g. duplicate keys)."""


class AuthenticationError(PermissionError):
    """Raised when caller credentials are missing or invalid (HTTP 401)."""


class AuthorizationError(PermissionError):
    """Raised when an authenticated principal lacks required permission (HTTP 403)."""


@dataclass(frozen=True)
class UserPrincipal:
    """Immutable authenticated user identity resolved exclusively on the server."""

    user_id: str
    display_name: str
    role: Role
    department: str
    allowed_skus: frozenset[str] | None = None
    can_view_unapproved_suppliers: bool = True
    allowed_policy_classifications: frozenset[str] = frozenset({"public"})
    permissions: frozenset[str] = frozenset()

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def can_access_sku(self, sku: str) -> bool:
        return self.allowed_skus is None or sku in self.allowed_skus

    def require_permission(self, permission: str, resource: str = "") -> None:
        if not self.has_permission(permission):
            detail = f"Permission '{permission}' denied for role '{self.role}'"
            if resource:
                detail += f" on {resource}"
            raise AuthorizationError(detail)

    def require_sku(self, sku: str) -> None:
        if not self.can_access_sku(sku):
            raise AuthorizationError(
                f"User '{self.user_id}' is not authorized to access SKU '{sku}'"
            )

    def to_public_dict(self) -> dict:
        return {
            "user_id": self.user_id,
            "display_name": self.display_name,
            "role": self.role,
            "department": self.department,
            "allowed_skus": sorted(self.allowed_skus) if self.allowed_skus is not None else ["*"],
            "can_view_unapproved_suppliers": self.can_view_unapproved_suppliers,
            "allowed_policy_classifications": sorted(self.allowed_policy_classifications),
            "permissions": sorted(self.permissions),
        }


def hash_api_key(raw_key: str) -> str:
    """Return domain-separated SHA-256 hex digest of an API key."""
    return hashlib.sha256(f"procurement-copilot:v1:{raw_key}".encode("utf-8")).hexdigest()


def configured_role_keys() -> list[tuple[str, str]]:
    """Read configured per-user demo API keys from environment variables."""
    return [
        ("emp-001", os.getenv("EMPLOYEE_KEY", "demo-employee")),
        ("emp-002", os.getenv("EMPLOYEE_2_KEY", "demo-employee-2")),
        ("buy-001", os.getenv("BUYER_KEY", "demo-buyer")),
        ("fin-001", os.getenv("FINANCE_KEY", "demo-finance")),
        ("adm-001", os.getenv("ADMIN_KEY", "demo-admin")),
    ]


def validate_distinct_keys(entries: list[tuple[str, str]]) -> None:
    """Reject duplicate non-empty API keys to prevent silent role shadowing."""
    non_empty = [k for _, k in entries if k]
    if len(set(non_empty)) != len(non_empty):
        raise ConfigurationError("Configured user API keys must be distinct")


def default_seed_users() -> list[dict]:
    """Build synthetic per-user directory records with hashed API keys."""
    keys = dict(configured_role_keys())
    validate_distinct_keys(list(keys.items()))
    return [
        {
            "user_id": "emp-001",
            "display_name": "Alice Operations",
            "role": "employee",
            "department": "operations",
            "key_hash": hash_api_key(keys["emp-001"]) if keys["emp-001"] else "",
            "allowed_skus": None,  # wildcard for baseline demo catalog
            "can_view_unapproved": 1,
            "active": 1,
        },
        {
            "user_id": "emp-002",
            "display_name": "Bob Safety",
            "role": "employee",
            "department": "safety",
            "key_hash": hash_api_key(keys["emp-002"]) if keys["emp-002"] else "",
            "allowed_skus": "P001,S001",  # SQL-enforced SKU row-level restriction
            "can_view_unapproved": 0,  # SQL-enforced approved-only supplier filter
            "active": 1,
        },
        {
            "user_id": "buy-001",
            "display_name": "Carol Procurement",
            "role": "buyer",
            "department": "procurement",
            "key_hash": hash_api_key(keys["buy-001"]) if keys["buy-001"] else "",
            "allowed_skus": None,
            "can_view_unapproved": 1,
            "active": 1,
        },
        {
            "user_id": "fin-001",
            "display_name": "David Finance",
            "role": "finance",
            "department": "finance",
            "key_hash": hash_api_key(keys["fin-001"]) if keys["fin-001"] else "",
            "allowed_skus": None,
            "can_view_unapproved": 1,
            "active": 1,
        },
        {
            "user_id": "adm-001",
            "display_name": "Eve Admin",
            "role": "admin",
            "department": "platform",
            "key_hash": hash_api_key(keys["adm-001"]) if keys["adm-001"] else "",
            "allowed_skus": None,
            "can_view_unapproved": 1,
            "active": 1,
        },
    ]


def legacy_role_to_user_id(role: str) -> str:
    """Map legacy shared-role owner labels during non-destructive DB migration."""
    return {
        "employee": "emp-001",
        "buyer": "buy-001",
        "finance": "fin-001",
        "admin": "adm-001",
    }.get(role, role)


def principal_from_row(row: dict) -> UserPrincipal:
    """Construct an immutable UserPrincipal from a SQLite users row."""
    role: Role = row["role"]
    if role not in ROLE_PERMISSIONS:
        raise ConfigurationError(f"Unknown role '{role}' for user '{row['user_id']}'")
    raw_skus = row.get("allowed_skus")
    allowed_skus: frozenset[str] | None = None
    if raw_skus is not None and str(raw_skus).strip() != "":
        allowed_skus = frozenset(
            s.strip().upper() for s in str(raw_skus).split(",") if s.strip()
        )
    return UserPrincipal(
        user_id=row["user_id"],
        display_name=row["display_name"],
        role=role,
        department=row["department"],
        allowed_skus=allowed_skus,
        can_view_unapproved_suppliers=bool(row.get("can_view_unapproved", 1)),
        allowed_policy_classifications=POLICY_CLASSIFICATIONS_BY_ROLE[role],
        permissions=ROLE_PERMISSIONS[role],
    )


def system_principal(purpose: str = "evaluation") -> UserPrincipal:
    """Read-only internal principal used strictly by offline evaluation harness."""
    return UserPrincipal(
        user_id=f"system-{purpose}",
        display_name="System Evaluator",
        role="buyer",
        department="evaluation",
        allowed_skus=None,
        can_view_unapproved_suppliers=True,
        allowed_policy_classifications=frozenset({"public", "procurement"}),
        permissions=frozenset({INVENTORY_READ, INVENTORY_READ_ALL, SUPPLIER_READ, SUPPLIER_READ_ALL, POLICY_READ}),
    )


def verify_api_key(raw_key: str, user_rows: list[dict]) -> UserPrincipal:
    """Validate API key against stored hashes and current env uniqueness rules."""
    # Always verify env-configured keys stay distinct (protects against runtime misconfig).
    validate_distinct_keys(configured_role_keys())
    if not raw_key:
        raise AuthenticationError("Missing API key")
    presented_hash = hash_api_key(raw_key)
    matched: dict | None = None
    # Constant-time scan across all active rows to reduce timing side channels.
    for row in user_rows:
        if not row.get("active", 1):
            continue
        stored_hash = row.get("key_hash") or ""
        if stored_hash and secrets.compare_digest(presented_hash, stored_hash):
            matched = row
    if matched is None:
        raise AuthenticationError("Invalid API key")
    return principal_from_row(matched)
