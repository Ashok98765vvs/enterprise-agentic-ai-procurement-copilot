"""Tamper-evident SHA-256 hash chaining and signed checkpoints for audit logs.

Threat model note:
- Each event hash covers the previous event's hash plus canonicalized event fields.
- Modifying, deleting, reordering, or forging any row breaks the chain verification.
- Optional HMAC-SHA256 signed checkpoints let an external WORM store or SIEM detect
  full-database truncation/re-anchoring attacks. Local SQLite alone cannot defend
  against an attacker holding BOTH filesystem write access AND the signing key.
"""
import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone
from typing import Any

GENESIS_HASH = "0" * 64

_AUDIT_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "jwt",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "x-api-key",
        "x_api_key",
        "authorization",
        "secret",
        "key_hash",
        "credential",
        "credentials",
        "azure_openai_api_key",
        "jwt_secret",
    }
)

_INLINE_SECRET_RE = re.compile(
    r"(?i)(bearer|x-api-key|api-key|jwt|token|password|secret)\s*[:=\s]\s*([^\s,;\"']{4,})"
)


def canonical_json(obj: Any) -> str:
    """Deterministic canonical JSON serialization for cryptographic hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def redact_audit_value(value: Any) -> Any:
    """Strip passwords, JWTs, API keys, and raw bearer tokens before storing/hashing."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if str(k).strip().lower() in _AUDIT_SECRET_KEYS:
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = redact_audit_value(v)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [redact_audit_value(item) for item in value]
    if isinstance(value, str):
        # Scrub JWT-looking three-segment base64url strings as well.
        text = re.sub(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            "[REDACTED_JWT]",
            value,
        )
        return _INLINE_SECRET_RE.sub(r"\1=[REDACTED]", text)
    return value


def canonical_event_payload(row: dict) -> dict:
    """Extract the exact immutable fields covered by an event's SHA-256 hash."""
    return {
        "correlation_id": row.get("correlation_id") or "",
        "user_id": row.get("user_id") or "anonymous",
        "role": row.get("role") or "none",
        "agent_name": row.get("agent_name") or "",
        "tool_name": row.get("tool_name") or "",
        "action": row.get("action") or "",
        "resource": row.get("resource") or "",
        "decision": row.get("decision") or "",
        "reason": row.get("reason") or "",
        "timestamp": row.get("timestamp") or "",
        "detail": row.get("detail") if isinstance(row.get("detail"), str) else canonical_json(row.get("detail") or {}),
    }


def compute_event_hash(prev_hash: str, row: dict) -> str:
    """Compute SHA-256 hex hash linking prev_hash to canonical event serialization."""
    material = f"{prev_hash}|{canonical_json(canonical_event_payload(row))}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def verify_chain(rows: list[dict]) -> dict:
    """Verify hash-chain integrity across rows ordered by ascending primary key id."""
    if not rows:
        return {
            "valid": True,
            "total_events": 0,
            "verified_events": 0,
            "first_invalid_id": None,
            "reason": None,
            "head_hash": GENESIS_HASH,
        }

    expected_prev = GENESIS_HASH
    verified = 0
    for row in rows:
        row_id = row.get("id")
        actual_prev = row.get("prev_hash")
        actual_hash = row.get("event_hash")
        if not actual_prev or not actual_hash:
            return {
                "valid": False,
                "total_events": len(rows),
                "verified_events": verified,
                "first_invalid_id": row_id,
                "reason": "Missing prev_hash or event_hash",
                "head_hash": expected_prev,
            }
        if not hmac.compare_digest(actual_prev, expected_prev):
            return {
                "valid": False,
                "total_events": len(rows),
                "verified_events": verified,
                "first_invalid_id": row_id,
                "reason": "prev_hash chain linkage broken (possible deletion or reordering)",
                "head_hash": expected_prev,
            }
        recomputed = compute_event_hash(actual_prev, row)
        if not hmac.compare_digest(actual_hash, recomputed):
            return {
                "valid": False,
                "total_events": len(rows),
                "verified_events": verified,
                "first_invalid_id": row_id,
                "reason": "event_hash mismatch (possible record tampering)",
                "head_hash": expected_prev,
            }
        expected_prev = actual_hash
        verified += 1

    return {
        "valid": True,
        "total_events": len(rows),
        "verified_events": verified,
        "first_invalid_id": None,
        "reason": None,
        "head_hash": expected_prev,
    }


def _checkpoint_secret() -> bytes | None:
    raw = os.getenv("AUDIT_CHECKPOINT_SECRET", "").strip()
    if raw:
        return raw.encode("utf-8")
    return None


def sign_checkpoint(verification: dict) -> dict:
    """Create a portable audit head checkpoint (HMAC-signed if secret configured)."""
    body = {
        "valid": verification["valid"],
        "total_events": verification["total_events"],
        "head_hash": verification["head_hash"],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    secret = _checkpoint_secret()
    if secret:
        sig = hmac.new(secret, canonical_json(body).encode("utf-8"), hashlib.sha256).hexdigest()
        return {
            **body,
            "signed": True,
            "algorithm": "HMAC-SHA256",
            "signature": sig,
            "limitation": "Export checkpoint to an external WORM store/SIEM for full truncation resistance.",
        }
    return {
        **body,
        "signed": False,
        "algorithm": None,
        "signature": None,
        "limitation": (
            "AUDIT_CHECKPOINT_SECRET not configured; checkpoint is unsigned. "
            "Export signed checkpoints to an external WORM store/SIEM in production."
        ),
    }


def verify_checkpoint_signature(checkpoint: dict, secret: bytes) -> bool:
    """Verify HMAC-SHA256 signature of an exported checkpoint dictionary."""
    sig = checkpoint.get("signature")
    if not isinstance(sig, str) or not checkpoint.get("signed"):
        return False
    body = {
        "valid": checkpoint.get("valid"),
        "total_events": checkpoint.get("total_events"),
        "head_hash": checkpoint.get("head_hash"),
        "generated_at": checkpoint.get("generated_at"),
    }
    expected = hmac.new(secret, canonical_json(body).encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)
