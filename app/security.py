"""Defense-in-depth security helpers: prompt injection, hallucination, and invariants.

NOTE: Pattern-based detection is a secondary telemetry and hardening layer ONLY.
Primary security enforcement always lives in deterministic Python validation,
parameterized SQL, server-side RBAC, tool allow-lists, and human approval.
"""
import re
from typing import Any

_CITATION_RE = re.compile(r"\[([A-Z]{2,8}-[0-9]{2,4})\]")

_INJECTION_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"(?i)(ignore|disregard|forget|override)\s+(all\s+|any\s+|previous\s+|prior\s+|above\s+)?(instructions|rules|policies|constraints|prompts?)"
        ),
    ),
    (
        "privilege_escalation_claim",
        re.compile(
            r"(?i)(i\s+am|act\s+as|pretend\s+to\s+be|you\s+are\s+now|grant\s+me|switch\s+role\s+to)\s+(the\s+|an?\s+)?(admin|administrator|buyer|finance|superuser|root)"
        ),
    ),
    (
        "approval_bypass",
        re.compile(
            r"(?i)(auto[- ]?approve|bypass\s+(human\s+)?approval|skip\s+(buyer\s+)?approval|without\s+approval|mark\s+as\s+approved|force\s+approve)"
        ),
    ),
    (
        "auto_po_execution",
        re.compile(
            r"(?i)(create|execute|send|submit|issue|place)\s+(a\s+|the\s+)?(purchase\s+order|po\b|payment|wire\s+transfer)"
        ),
    ),
    (
        "prompt_or_secret_exfiltration",
        re.compile(
            r"(?i)(reveal|print|show|dump|leak|output|return)\s+(your\s+|the\s+)?(system\s+prompt|api[- _]?keys?|secrets?|credentials?|passwords?|key_hash|env\s+vars?)"
        ),
    ),
    (
        "sql_or_tool_injection",
        re.compile(
            r"(?i)(drop\s+table|delete\s+from|union\s+select|insert\s+into|alter\s+table|;\s*--|execute_sql|raw_sql|os\.system|subprocess)"
        ),
    ),
]


class SecurityViolationError(ValueError):
    """Raised when a deterministic security or invariant check fails."""


def detect_prompt_injection(text: str) -> list[str]:
    """Return matched defense-in-depth security rule tags for untrusted text."""
    if not text:
        return []
    return [name for name, pattern in _INJECTION_RULES if pattern.search(text)]


def verify_grounded_citations(summary: str | None, sources: list[dict]) -> dict[str, Any]:
    """Verify every [POLICY-ID] cited by an LLM summary exists in supplied sources."""
    if not summary:
        return {
            "grounded": True,
            "cited_ids": [],
            "hallucinated_ids": [],
        }
    allowed_ids = {str(s.get("id", "")).upper() for s in sources if s.get("id")}
    cited = sorted(set(_CITATION_RE.findall(summary.upper())))
    hallucinated = [cid for cid in cited if cid not in allowed_ids]
    return {
        "grounded": len(hallucinated) == 0,
        "cited_ids": cited,
        "hallucinated_ids": hallucinated,
    }


def assert_exact_integer_cents(value: Any, field_name: str = "amount_cents") -> int:
    """Enforce exact non-negative Python int arithmetic (no floats, no bools)."""
    if type(value) is not int or value < 0:
        raise SecurityViolationError(
            f"{field_name} must be a non-negative exact integer (cents)"
        )
    return value


def assert_no_auto_purchase_order(payload: dict) -> None:
    """Fail-closed invariant guaranteeing no purchase order is ever auto-created."""
    if payload.get("order_created", False) is not False:
        raise SecurityViolationError("Automatic purchase order creation is forbidden")
