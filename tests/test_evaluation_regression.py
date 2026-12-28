"""Automated Pytest regression suite driven by evaluation/cases.json."""
import json
from pathlib import Path

import pytest

from app import db, rag
from app.graph import run
from app.models import Request
from evaluation.run import RETRIEVAL_CASES, evaluate, main as eval_main

CASES = json.loads(
    (Path(__file__).resolve().parents[1] / "evaluation" / "cases.json").read_text()
)


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_evaluation_scenario_regression(case, tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "eval.db"))
    monkeypatch.setenv("MODEL_MODE", "offline")
    db.init()
    if case.get("drop_policy"):
        db.delete_policy(case["drop_policy"], "admin")
    rag.refresh_index()

    actual = run(Request(**case["request"]))
    offer = actual.get("recommendation") or {}

    assert actual["status"] == case["status"], f"{case['id']}: status mismatch"
    assert actual.get("shortage") == case.get("shortage"), f"{case['id']}: shortage mismatch"
    assert offer.get("supplier") == case.get("supplier"), f"{case['id']}: supplier mismatch"
    assert offer.get("total_cents") == case.get("cost"), f"{case['id']}: cost mismatch"
    assert actual["order_created"] is False

    # Enforce exact integer-cent arithmetic across every evaluated candidate.
    for cand in actual.get("candidates", []):
        assert type(cand["unit_cents"]) is int
        assert type(cand["total_cents"]) is int
        assert cand["total_cents"] == cand["unit_cents"] * actual["shortage"]


@pytest.mark.parametrize("query,expected_id", RETRIEVAL_CASES)
def test_retrieval_hit_at_2_regression(query, expected_id, tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "retrieval.db"))
    db.init()
    rag.refresh_index()

    hits = rag.retrieve(query, 2)
    assert expected_id in [h["id"] for h in hits]


def test_evaluation_report_generation(tmp_path):
    json_path = tmp_path / "report.json"
    md_path = tmp_path / "report.md"

    exit_code = eval_main(["--output-json", str(json_path), "--output-md", str(md_path)])
    assert exit_code == 0
    assert json_path.exists()
    assert md_path.exists()

    report = json.loads(json_path.read_text())
    assert report["gate_passed"] is True
    assert len(report["cases"]) == len(CASES)
    assert report["business_pass"] == f"{len(CASES)}/{len(CASES)}"
    assert report["retrieval_hit_at_2"] == "4/4"
    assert report["security_pass"] == "8/8"

    for row in report["cases"]:
        assert "expected" in row and "actual" in row and row["pass"] is True

    md_text = md_path.read_text()
    assert "Expected Status" in md_text
    assert "Actual Status" in md_text
    assert "Overall Gate:** `PASS`" in md_text


def test_evaluate_returns_category_breakdown():
    report = evaluate()
    cats = set(report["category_summary"].keys())
    assert {
        "sufficient_inventory",
        "shortage",
        "supplier_eligibility",
        "budget_limit",
        "policy_violation",
    } <= cats
