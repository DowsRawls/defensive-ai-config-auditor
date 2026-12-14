from __future__ import annotations

import argparse
import json
from pathlib import Path

from .analyzer import DOMAINS, AnalysisError, analyze_file, scan_directory
from .baseline import BaselineError, apply_baseline, load_baseline
from .evaluator import evaluate, load_cases, validate_cases, validate_predictions
from .reporting import meets_failure_threshold, summarize_report, to_sarif, to_text, to_html
from .rules import rules_report
from .suppressions import SuppressionError, apply_suppressions, load_suppressions


def _add_output_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--rule",
        action="append",
        help="enable only this rule ID; repeat to enable multiple rules",
    )
    parser.add_argument("--format", choices=("json", "sarif", "text", "html"), default="json")
    parser.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high"),
        default="none",
        help="return exit code 2 when a finding meets this severity threshold",
    )
    parser.add_argument(
        "--suppressions",
        type=Path,
        help="JSON file of reviewed, time-limited finding suppressions",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        help="previous JSON report; --fail-on then applies only to new findings",
    )


def _apply_requested_suppressions(report: dict, path: Path | None) -> None:
    if path is not None:
        apply_suppressions(report, load_suppressions(path))


def _apply_requested_baseline(report: dict, path: Path | None) -> None:
    if path is not None:
        apply_baseline(report, load_baseline(path), str(path))


def _print_report(report: dict, output_format: str) -> None:
    report["summary"] = summarize_report(report)
    if output_format == "html":
        print(to_html(report))
        return
    if output_format == "text":
        print(to_text(report))
        return
    output = to_sarif(report) if output_format == "sarif" else report
    print(json.dumps(output, indent=2))


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze configurations and evaluate benchmark results")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("rules", help="list deterministic analyzer rules as JSON")
    analyze = sub.add_parser("analyze", help="run deterministic defensive checks on a configuration")
    analyze.add_argument("config", type=Path)
    analyze.add_argument("--domain", choices=DOMAINS, required=True)
    _add_output_options(analyze)
    scan = sub.add_parser("scan", help="analyze an explicitly selected set of files below a directory")
    scan.add_argument("root", type=Path)
    scan.add_argument("--domain", choices=DOMAINS, required=True)
    scan.add_argument("--pattern", required=True, help="relative glob, for example '**/compose*.yaml'")
    scan.add_argument("--max-files", type=int, default=100)
    _add_output_options(scan)
    validate = sub.add_parser("validate", help="validate benchmark YAML files")
    validate.add_argument("benchmark", type=Path)
    validate.add_argument("--schema", type=Path, default=Path("schemas/case.schema.json"))
    score = sub.add_parser("evaluate", help="score a predictions JSON file")
    score.add_argument("predictions", type=Path)
    score.add_argument("benchmark", type=Path)
    score.add_argument("--schema", type=Path, default=Path("schemas/predictions.schema.json"))
    args = parser.parse_args()

    if args.command == "rules":
        print(json.dumps(rules_report(), indent=2))
        return 0

    if args.command == "analyze":
        try:
            result = analyze_file(args.config, args.domain, args.rule)
            _apply_requested_suppressions(result, args.suppressions)
            _apply_requested_baseline(result, args.baseline)
        except (AnalysisError, SuppressionError, BaselineError) as exc:
            print(f"Could not analyze configuration: {exc}")
            return 1
        _print_report(result, args.format)
        return 2 if meets_failure_threshold(result, args.fail_on, args.baseline is not None) else 0

    if args.command == "scan":
        try:
            result = scan_directory(
                args.root, args.domain, args.pattern, args.max_files, args.rule
            )
            _apply_requested_suppressions(result, args.suppressions)
            _apply_requested_baseline(result, args.baseline)
        except (AnalysisError, SuppressionError, BaselineError) as exc:
            print(f"Could not scan directory: {exc}")
            return 1
        _print_report(result, args.format)
        if result["failed_files"]:
            return 1
        return 2 if meets_failure_threshold(result, args.fail_on, args.baseline is not None) else 0

    if args.command == "validate":
        errors = validate_cases(args.benchmark, args.schema)
        if errors:
            print("\n".join(errors))
            return 1
        print(f"Validated {len(load_cases(args.benchmark))} cases")
        return 0

    try:
        predictions = json.loads(args.predictions.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Could not read predictions: {exc}")
        return 1
    errors = validate_cases(args.benchmark, Path("schemas/case.schema.json"))
    if errors:
        print("\n".join(errors))
        return 1
    cases = load_cases(args.benchmark)
    errors = validate_predictions(predictions, args.schema, {case["id"] for case in cases})
    if errors:
        print("\n".join(errors))
        return 1
    print(json.dumps(evaluate(cases, predictions), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
