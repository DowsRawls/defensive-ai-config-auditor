from pathlib import Path

import pytest

from defensive_ai_config_auditor.analyzer import analyze_text
from defensive_ai_config_auditor.evaluator import load_cases
from defensive_ai_config_auditor.rules import rules_report

CASES = [
    c for c in load_cases(Path(__file__).parents[1] / "benchmark") if "holdout" not in c.get("tags", [])
]


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_reviewed_cases(case):
    actual = analyze_text(case["config"], case["domain"])
    assert sorted((f["id"], f["severity"]) for f in actual["findings"]) == sorted(
        (f["id"], f["severity"]) for f in case["expected_findings"]
    )
    for item in actual["findings"]:
        assert all(1 <= n <= len(case["config"].splitlines()) for n in item["lines"])


def test_all_policies_have_references_and_examples():
    tested = {f["id"] for c in CASES for f in c["expected_findings"]}
    for rule in rules_report()["rules"]:
        assert rule["id"] in tested
        assert rule["reference"].startswith("https://")
        assert all(rule[k] for k in ("description", "remediation", "ru", "de", "applies"))


def test_ssh_scopes_are_separate():
    assert not analyze_text("PermitRootLogin yes\nMatch User demo\nPasswordAuthentication yes", "linux")[
        "findings"
    ]


def test_docker_read_only_options_and_merges():
    text = "x-base: &base {user: '1000', read_only: true}\nservices:\n  app:\n    <<: *base\n    volumes: ['/var/run/docker.sock:/var/run/docker.sock:ro,z']"
    assert not analyze_text(text, "docker")["findings"]
