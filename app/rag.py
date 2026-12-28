"""Local sparse-vector retriever (token cosine) backed by SQLite policies.

Supports data-layer policy classification filtering so restricted policies
(e.g., finance, internal) never appear in retrieval results for unauthorized
principals. Call refresh_index() after policy mutations to rebuild cached
sparse vectors immediately.
"""
import json
import math
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone

from app import db
from app.auth import UserPrincipal
from app.security import scan_untrusted_documents

_INDEX_CACHE: dict[str, dict] = {}


def vector(text: str) -> Counter:
    return Counter(re.findall(r"[a-z0-9]+", text.lower()))


def cosine(a: Counter, b: Counter) -> float:
    den = math.sqrt(sum(x * x for x in a.values()) * sum(x * x for x in b.values()))
    return sum(v * b.get(k, 0) for k, v in a.items()) / den if den else 0.0


def _cache_key() -> str:
    return str(db.db_path().resolve())


def _load_raw_policies() -> tuple[list[dict], str]:
    try:
        rows = db.all_policies()
        return rows, "sqlite"
    except sqlite3.OperationalError:
        return json.loads((db.DATA / "policies.json").read_text()), "file_fallback"


def refresh_index() -> dict:
    key = _cache_key()
    docs, source = _load_raw_policies()
    entries = [
        {"doc": d, "vec": vector(d["title"] + " " + d["text"])}
        for d in docs
    ]
    refreshed_at = datetime.now(timezone.utc).isoformat()
    _INDEX_CACHE[key] = {
        "entries": entries,
        "count": len(entries),
        "source": source,
        "refreshed_at": refreshed_at,
    }
    return {
        "count": len(entries),
        "source": source,
        "refreshed_at": refreshed_at,
    }


def index_status() -> dict:
    key = _cache_key()
    cached = _INDEX_CACHE.get(key)
    if cached is None:
        return refresh_index()
    return {
        "count": cached["count"],
        "source": cached["source"],
        "refreshed_at": cached["refreshed_at"],
    }


def retrieve(
    query: str,
    top_k: int = 3,
    principal: UserPrincipal | None = None,
) -> list[dict]:
    key = _cache_key()
    if key not in _INDEX_CACHE:
        refresh_index()
    entries = _INDEX_CACHE[key]["entries"]

    # Enforce classification ACLs at retrieval time (defense-in-depth with SQL).
    allowed_ids: set[str] | None = None
    if principal is not None:
        allowed_rows = db.all_policies(principal=principal)
        allowed_ids = {r["id"] for r in allowed_rows}

    q = vector(query)
    ranked = sorted(
        (
            (cosine(q, e["vec"]), e["doc"])
            for e in entries
            if allowed_ids is None or e["doc"]["id"] in allowed_ids
        ),
        key=lambda x: (-x[0], x[1]["id"]),
    )
    return [{**d, "score": round(score, 4)} for score, d in ranked if score > 0][:top_k]


def policy_answer(query: str, principal: UserPrincipal | None = None) -> dict:
    raw_sources = retrieve(query, 2, principal=principal)
    safe_sources, flagged_sources = scan_untrusted_documents(raw_sources)
    quarantined_ids = [d["id"] for d in flagged_sources]
    rag_flags = sorted({f for d in flagged_sources for f in d.get("security_flags", [])})
    return {
        "answer": " ".join(f'{d["text"]} [{d["id"]}]' for d in safe_sources)
        if safe_sources
        else (
            "Retrieved policy document(s) were quarantined due to suspicious instruction patterns; ask the procurement team."
            if flagged_sources
            else "No relevant policy found; ask the procurement team."
        ),
        "sources": safe_sources + flagged_sources,
        "safe_sources": safe_sources,
        "quarantined_policy_ids": quarantined_ids,
        "rag_security_flags": rag_flags,
        "mode": "extractive_offline",
    }
