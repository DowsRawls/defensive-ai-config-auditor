import json
import subprocess
import sys


def test_rules_cli_outputs_stable_catalog():
    result = subprocess.run(
        [sys.executable, "-m", "defensive_ai_config_auditor.cli", "rules"],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["ruleset_version"] == 2
    assert report["rules_count"] == 72
    assert report["advisory_only"] is True
    assert [(rule["domain"], rule["id"]) for rule in report["rules"]] == sorted(
        (rule["domain"], rule["id"]) for rule in report["rules"]
    )
    assert {rule["severity"] for rule in report["rules"]} == {"low", "medium", "high"}


def test_analyze_cli_outputs_json(tmp_path):
    config = tmp_path / "nginx.conf"
    config.write_text("ssl_protocols TLSv1 TLSv1.2;\n", encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "defensive_ai_config_auditor.cli",
            "analyze",
            str(config),
            "--domain",
            "nginx",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["domain"] == "nginx"
    assert report["findings_count"] == 1
    assert report["findings"][0]["id"] == "legacy-tls-protocols"


def test_analyze_cli_applies_explicit_rule_allowlist(tmp_path):
    config = tmp_path / "nginx.conf"
    config.write_text("ssl_protocols TLSv1 TLSv1.2;\nautoindex on;\n", encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "defensive_ai_config_auditor.cli",
            "analyze",
            str(config),
            "--domain",
            "nginx",
            "--rule",
            "directory-listing-enabled",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["enabled_rules"] == ["directory-listing-enabled"]
    assert [finding["id"] for finding in report["findings"]] == ["directory-listing-enabled"]


def test_analyze_cli_rejects_missing_file(tmp_path):
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "defensive_ai_config_auditor.cli",
            "analyze",
            str(tmp_path / "missing.conf"),
            "--domain",
            "linux",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert "Could not analyze configuration" in result.stdout


def test_scan_cli_outputs_aggregate_json(tmp_path):
    (tmp_path / "nginx.conf").write_text("autoindex on;\n", encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "defensive_ai_config_auditor.cli",
            "scan",
            str(tmp_path),
            "--domain",
            "nginx",
            "--pattern",
            "*.conf",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["analyzed_files"] == 1
    assert report["findings_count"] == 1
    assert report["reports"][0]["file"] == "nginx.conf"


def test_analyze_cli_emits_sarif_and_uses_distinct_policy_exit_code(tmp_path):
    config = tmp_path / "nginx.conf"
    config.write_text("autoindex on;\n", encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "defensive_ai_config_auditor.cli",
            "analyze",
            str(config),
            "--domain",
            "nginx",
            "--format",
            "sarif",
            "--fail-on",
            "medium",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 2
    sarif = json.loads(result.stdout)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "directory-listing-enabled"


def test_scan_cli_returns_input_error_after_printing_report(tmp_path):
    (tmp_path / "good.conf").write_text("autoindex off;\n", encoding="utf-8")
    (tmp_path / "bad.conf").write_bytes(b"\xff")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "defensive_ai_config_auditor.cli",
            "scan",
            str(tmp_path),
            "--domain",
            "nginx",
            "--pattern",
            "*.conf",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 1
    report = json.loads(result.stdout)
    assert report["analyzed_files"] == 1
    assert report["failed_files"] == 1


def test_scan_cli_applies_reviewed_suppression(tmp_path):
    (tmp_path / "nginx.conf").write_text("autoindex on;\n", encoding="utf-8")
    suppressions = tmp_path / "suppressions.json"
    suppressions.write_text(
        json.dumps(
            {
                "version": 1,
                "suppressions": [
                    {
                        "finding_id": "directory-listing-enabled",
                        "file": "nginx.conf",
                        "reason": "Reviewed fixture",
                        "expires_on": "2099-01-01",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "defensive_ai_config_auditor.cli",
            "scan",
            str(tmp_path),
            "--domain",
            "nginx",
            "--pattern",
            "*.conf",
            "--suppressions",
            str(suppressions),
            "--fail-on",
            "medium",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["findings_count"] == 1
    assert report["suppressed_findings_count"] == 1


def test_scan_cli_baseline_gates_only_new_findings(tmp_path):
    (tmp_path / "nginx.conf").write_text("autoindex on;\n", encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        json.dumps(
            {
                "root": str(tmp_path),
                "domain": "nginx",
                "pattern": "*.conf",
                "reports": [
                    {
                        "file": "nginx.conf",
                        "domain": "nginx",
                        "findings": [{"id": "directory-listing-enabled"}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "defensive_ai_config_auditor.cli",
            "scan",
            str(tmp_path),
            "--domain",
            "nginx",
            "--pattern",
            "*.conf",
            "--baseline",
            str(baseline),
            "--fail-on",
            "medium",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["baseline"]["new_findings_count"] == 0
    assert report["baseline"]["unchanged_findings_count"] == 1
    assert report["reports"][0]["findings"][0]["baseline_state"] == "unchanged"


def test_text_cli_preserves_policy_exit_and_reports_partial_scan(tmp_path):
    (tmp_path / "good.conf").write_text("autoindex on;\n", encoding="utf-8")
    command = [
        sys.executable,
        "-m",
        "defensive_ai_config_auditor.cli",
        "scan",
        str(tmp_path),
        "--domain",
        "nginx",
        "--pattern",
        "*.conf",
        "--format",
        "text",
        "--fail-on",
        "medium",
    ]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 2
    assert "directory-listing-enabled (active)" in result.stdout
    assert "good.conf:1" in result.stdout
    (tmp_path / "bad.conf").write_bytes(b"\xff")
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    assert result.returncode == 1
    assert "Files: analyzed=1, failed=1" in result.stdout
    assert "ERROR: bad.conf:" in result.stdout
