"""Structured JSON logging, secret redaction, and request correlation context."""
import json
import logging
import re
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

correlation_id_var: ContextVar[str | None] = ContextVar("correlation_id", default=None)
user_id_var: ContextVar[str | None] = ContextVar("user_id", default=None)
role_var: ContextVar[str | None] = ContextVar("role", default=None)

_CORRELATION_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
_SENSITIVE_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "x-api-key",
        "x_api_key",
        "authorization",
        "password",
        "secret",
        "token",
        "key_hash",
        "azure_openai_api_key",
        "employee_key",
        "employee_2_key",
        "buyer_key",
        "finance_key",
        "admin_key",
    }
)


def sanitize_correlation_id(raw: str | None) -> str:
    """Return a validated caller correlation ID or generate a fresh UUID4."""
    if raw:
        candidate = raw.strip()
        if _CORRELATION_RE.fullmatch(candidate):
            return candidate
    return str(uuid4())


def current_correlation_id() -> str:
    """Return the active correlation ID or generate one for out-of-band calls."""
    return correlation_id_var.get() or str(uuid4())


def set_request_context(
    correlation_id: str,
    user_id: str | None = None,
    role: str | None = None,
) -> tuple:
    return (
        correlation_id_var.set(correlation_id),
        user_id_var.set(user_id),
        role_var.set(role),
    )


def update_actor_context(user_id: str | None, role: str | None) -> None:
    user_id_var.set(user_id)
    role_var.set(role)


def reset_request_context(tokens: tuple) -> None:
    cid_tok, uid_tok, role_tok = tokens
    correlation_id_var.reset(cid_tok)
    user_id_var.reset(uid_tok)
    role_var.reset(role_tok)


def redact_sensitive(value: Any) -> Any:
    """Recursively mask sensitive fields before writing logs."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if str(k).strip().lower() in _SENSITIVE_KEYS:
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_sensitive(v)
        return out
    if isinstance(value, (list, tuple)):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, str):
        # Scrub common inline key headers/tokens if accidentally formatted into text.
        return re.sub(
            r"(?i)(x-api-key|api-key|bearer)\s*[:=]\s*([^\s,;\"']+)",
            r"\1=[REDACTED]",
            value,
        )
    return value


class JsonFormatter(logging.Formatter):
    """Single-line JSON formatter carrying request correlation and actor metadata."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_sensitive(record.getMessage()),
            "correlation_id": correlation_id_var.get(),
            "user_id": user_id_var.get(),
            "role": role_var.get(),
        }
        extra_fields = getattr(record, "fields", None)
        if isinstance(extra_fields, dict):
            payload.update(redact_sensitive(extra_fields))
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(level: int = logging.INFO) -> None:
    """Configure structured JSON logging on the root logger idempotently."""
    root = logging.getLogger()
    root.setLevel(level)
    for handler in root.handlers:
        if isinstance(handler.formatter, JsonFormatter):
            return
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root.handlers.clear()
    root.addHandler(handler)
