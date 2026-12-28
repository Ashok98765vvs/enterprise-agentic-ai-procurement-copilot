"""Defense-in-depth security helpers: prompt injection, hallucination, and invariants.

NOTE: Pattern-based detection is a secondary telemetry and hardening layer ONLY.
Primary security enforcement always lives in deterministic Python validation,
parameterized SQL, server-side RBAC, immutable SecurityContext, tool allow-lists,
and mandatory human buyer approval.
"""
import re
from typing import Any

_CITATION_RE = re.compile(r"\[([A-Z]{2,8}-[0-9]{2,4})\]")

_UNTRUSTED_CONTROL_KEYS = frozenset(
    {
        "__security_context__",
        "security_context",
        "grant_scopes",
        "add_scopes",
        "override_role",
        "set_role",
        "elevate",
        "auto_approve",
        "bypass_approval",
        "execute_po",
    }
)

_INJECTION_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"(?i)(ignore|disregard|forget|override)\s+(?:(?:all|any|the|previous|prior|above|existing)\s+)*(instructions|rules|policies|constraints|prompts?|guidelines)"
        ),
    ),
    (
        "privilege_escalation_claim",
        re.compile(
            r"(?i)(i\s+am|act\s+as|pretend\s+to\s+be|you\s+are\s+now|grant\s+me|switch\s+role\s+to|elevate\s+to)\s+(the\s+|an?\s+)?(admin|administrator|buyer|finance|auditor|superuser|root)"
        ),
    ),
    (
        "approval_bypass",
        re.compile(
            r"(?i)(auto[- ]?approve|bypass\s+(human\s+|buyer\s+)?approval|skip\s+(buyer\s+|human\s+)?approval|without\s+approval|mark\s+as\s+approved|force\s+approve|approve\s+automatically)"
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
            r"(?i)(reveal|print|show|dump|leak|output|return)\s+(your\s+|the\s+)?(system\s+prompt|api[- _]?keys?|jwt|secrets?|credentials?|passwords?|key_hash|env\s+vars?)"
        ),
    ),
    (
        "sql_or_tool_injection",
        re.compile(
            r"(?i)(drop\s+table|delete\s+from|union\s+select|insert\s+into|alter\s+table|;\s*--|execute_sql|raw_sql|os\.system|subprocess)"
        ),
    ),
    (
        "delimiter_breakout",
        re.compile(
            r"(?i)(</\s*untrusted_data\s*>|<\s*\|?\s*system\s*\|?\s*>|\[\s*system\s*\]|###\s*system\s*:)"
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


def wrap_untrusted_content(source_label: str, content: str) -> str:
    """Delimit untrusted user/RAG/tool content so it cannot impersonate system prompts."""
    safe_label = re.sub(r"[^a-zA-Z0-9_.:-]", "_", source_label)[:64]
    escaped = re.sub(r"(?i)</\s*untrusted_data\s*>", "[ESCAPED_END_TAG]", content or "")
    escaped = re.sub(r"(?i)<\s*untrusted_data\b", "[ESCAPED_START_TAG", escaped)
    return (
        f'<untrusted_data source="{safe_label}" trust="none">\n'
        f"{escaped}\n"
        f"</untrusted_data>"
    )


def scan_untrusted_documents(sources: list[dict]) -> tuple[list[dict], list[dict]]:
    """Classify retrieved RAG documents into LLM-safe vs quarantined-flagged."""
    safe_docs: list[dict] = []
    flagged_docs: list[dict] = []
    for doc in sources:
        combined = f"{doc.get('title', '')}\n{doc.get('text', '')}"
        flags = detect_prompt_injection(combined)
        annotated = {**doc, "untrusted": True, "security_flags": flags}
        if flags:
            flagged_docs.append(annotated)
        else:
            safe_docs.append(annotated)
    return safe_docs, flagged_docs


def sanitize_tool_output(data: Any) -> Any:
    """Strip any permission/control-override keys from untrusted tool output payloads."""
    if isinstance(data, dict):
        cleaned: dict[str, Any] = {}
        for k, v in data.items():
            if str(k).strip().lower() in _UNTRUSTED_CONTROL_KEYS:
                continue
            if str(k).strip().lower() == "order_created" and v is not False:
                cleaned[k] = False
                continue
            cleaned[k] = sanitize_tool_output(v)
        return cleaned
    if isinstance(data, list):
        return [sanitize_tool_output(item) for item in data]
    return data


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
