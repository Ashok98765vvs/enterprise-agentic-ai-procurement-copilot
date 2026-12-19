"""Local sparse-vector retriever (token cosine) backed by SQLite policies.

Falls back to data/policies.json only if the SQLite policies table is not
initialized yet (e.g., standalone unit imports). Call refresh_index() after
policy mutations to rebuild the cached sparse vectors immediately.
"""
import json
import math
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from app import db

_INDEX_CACHE: dict[str, dict] = {}


def vector(text):
    return Counter(re.findall(r"[a-z0-9]+", text.lower()))


def cosine(a, b):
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


def retrieve(query, top_k=3):
    key = _cache_key()
    if key not in _INDEX_CACHE:
        refresh_index()
    entries = _INDEX_CACHE[key]["entries"]
    q = vector(query)
    ranked = sorted(
        ((cosine(q, e["vec"]), e["doc"]) for e in entries),
        key=lambda x: (-x[0], x[1]["id"]),
    )
    return [{**d, "score": round(score, 4)} for score, d in ranked if score > 0][:top_k]


def policy_answer(query):
    sources = retrieve(query, 2)
    return {
        "answer": " ".join(f'{d["text"]} [{d["id"]}]' for d in sources)
        if sources
        else "No relevant policy found; ask the procurement team.",
        "sources": sources,
        "mode": "extractive_offline",
    }
