import json

import pytest

from defensive_ai_config_auditor.analyzer import analyze_text, scan_directory
from defensive_ai_config_auditor.baseline import apply_baseline
from defensive_ai_config_auditor.reporting import meets_failure_threshold, to_sarif, to_text
from defensive_ai_config_auditor.suppressions import apply_suppressions


def test_new_service_is_not_covered_by_previous_review():
    original = "services:\n  web: {privileged: true}\n"
    old = analyze_text(original, "docker")
    new = analyze_text("# moved\n" + original + "  worker: {privileged: true}\n", "docker")
    apply_baseline(new, old, "previous")
    apply_suppressions(
        new,
        [
            {
                "finding_id": "privileged-container",
                "file": "configuration",
                "target": "web",
                "reason": "fixture",
                "expires_on": "2099-01-01",
            }
        ],
    )
    assert meets_failure_threshold(new, "high", only_new=True)
    for f in new["findings"]:
        assert f["baseline_state"] == ("new" if f["target"] == "worker" else "unchanged")
        if f["target"] == "worker":
            assert "suppression" not in f


def test_unreadable_is_unknown_and_errors_do_not_echo_data(tmp_path):
    path = tmp_path / "test.yml"
    path.write_text("services: {web: {privileged: true}}")
    old = scan_directory(tmp_path, "docker", "*.yml")
    path.write_text("services:\n  web:\n    label: [EXAMPLE_MARKER}\n")
    report = scan_directory(tmp_path, "docker", "*.yml")
    apply_baseline(report, old, "previous")
    assert report["failed_files"] == 1
    assert report["baseline"]["resolved_findings_count"] == 0
    assert report["baseline"]["unknown_findings_count"] == old["findings_count"]
    assert "line 3" in report["errors"][0]["error"]
    for output in (to_text(report), json.dumps(report), json.dumps(to_sarif(report))):
        assert "EXAMPLE_MARKER" not in output


@pytest.mark.parametrize("sep", [" ", "\n   ", "\t", " # note\n"])
def test_directives_are_independent_of_line_boundaries(sep):
    text = sep.join(["server {", 'set $label "a#;{}";', "autoindex on;", "}"])
    report = analyze_text(text, "nginx")
    assert [f["id"] for f in report["findings"]] == ["directory-listing-enabled"]
    assert report["findings"][0]["lines"] == [1 + 2 * sep.count("\n")]


def test_permissions_are_octal_and_consistent():
    assert analyze_text("mode: 640", "permissions") == analyze_text('mode: "0640"', "permissions")
    with pytest.raises(ValueError):
        analyze_text("mode: 888", "permissions")


def test_docker_duplicate_values_are_rejected():
    with pytest.raises(ValueError, match="duplicate YAML key"):
        analyze_text("services: {app: {user: 0, user: 1000}}", "docker")
