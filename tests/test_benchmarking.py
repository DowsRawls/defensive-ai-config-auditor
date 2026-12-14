from unittest.mock import patch

import pytest

from defensive_ai_config_auditor.assistant import ModelError
from defensive_ai_config_auditor.benchmarking import ROOT, compare, dashboard_benchmark, dataset, run_cases
from defensive_ai_config_auditor.evaluator import evaluate


def test_holdout_is_disjoint():
    path = ROOT / "benchmark"
    holdout = dataset(path, "holdout")
    assert len(holdout) == 18
    assert {c["id"] for c in holdout}.isdisjoint({c["id"] for c in dataset(path, "development")})


def test_coverage_and_abstention_are_distinct():
    cases = [{"domain": "linux", "id": key, "expected_findings": []} for key in ["a", "b", "c"]]
    result = evaluate(
        cases,
        [
            {"case_id": "a", "finding_ids": [], "decision": "insufficient_context"},
            {"case_id": "b", "finding_ids": [], "decision": "error"},
        ],
    )
    assert result["coverage"] == 0 and result["false_positive_rate"] is None
    assert result["abstained"] == result["errors"] == result["missing"] == 1


def test_benchmark_is_offline_and_deidentified():
    with patch("defensive_ai_config_auditor.assistant._transport") as send:
        report = dashboard_benchmark(
            {"runs": {"partial": [{"case_id": "docker-001", "finding_ids": [], "notes": "private"}]}}
        )
    send.assert_not_called()
    assert "private" not in repr(report)
    assert report["runs"]["partial"]["metrics"]["reviewed"] == 1
    assert len(report["runs"]["rules"]["metrics"]["by_domain"]) == 9


def test_model_errors_are_recorded():
    cases = dataset(ROOT / "benchmark", "holdout", 1)
    with patch("defensive_ai_config_auditor.benchmarking.run_review", side_effect=ModelError()):
        predictions = run_cases(cases, "ollama:test")
    assert compare(cases, "holdout", {"test": predictions})["runs"]["test"]["metrics"]["errors"] == 1
    with pytest.raises(ValueError):
        run_cases(cases, "cloud:demo")
