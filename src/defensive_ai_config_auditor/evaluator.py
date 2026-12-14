from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator


def load_cases(root: Path) -> list[dict[str, Any]]:
    return [yaml.safe_load(path.read_text(encoding="utf-8")) for path in sorted(root.rglob("*.yaml"))]


def validate_cases(root: Path, schema_path: Path) -> list[str]:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    errors: list[str] = []
    seen: set[str] = set()
    for path in sorted(root.rglob("*.yaml")):
        try:
            case = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            errors.append(f"{path}: invalid YAML")
            continue
        for error in validator.iter_errors(case):
            location = ".".join(str(part) for part in error.absolute_path) or "<root>"
            errors.append(f"{path}:{location}: {error.message}")
        case_id = case.get("id") if isinstance(case, dict) else None
        if not isinstance(case_id, str):
            continue
        if case_id in seen:
            errors.append(f"{path}: duplicate id {case_id}")
        if case_id:
            seen.add(case_id)
    if not seen:
        errors.append(f"{root}: no YAML cases found")
    return errors


def validate_predictions(
    predictions: Any,
    schema_path: Path,
    known_case_ids: set[str] | None = None,
) -> list[str]:
    """Validate prediction structure, uniqueness, and optional benchmark membership."""
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    errors: list[str] = []
    for error in sorted(validator.iter_errors(predictions), key=lambda item: list(item.absolute_path)):
        location = ".".join(str(part) for part in error.absolute_path) or "<root>"
        errors.append(f"predictions:{location}: {error.message}")

    if not isinstance(predictions, list):
        return errors

    seen: set[str] = set()
    for index, prediction in enumerate(predictions):
        if not isinstance(prediction, dict):
            continue
        case_id = prediction.get("case_id")
        if not isinstance(case_id, str):
            continue
        if case_id in seen:
            errors.append(f"predictions:{index}.case_id: duplicate case id {case_id}")
        seen.add(case_id)
        if known_case_ids is not None and case_id not in known_case_ids:
            errors.append(f"predictions:{index}.case_id: unknown case id {case_id}")
    return errors


def _score(cases: list[dict[str, Any]], supplied: dict[str, dict[str, Any]]) -> dict[str, Any]:
    tp = fp = fn = controls = reviewed_controls = control_fp = 0
    remedied = assessed = reviewed = abstained = failed = missing = 0
    for case in cases:
        prediction = supplied.get(case["id"], {})
        status = prediction.get("decision", "review")
        wanted = {f["id"] for f in case["expected_findings"]}
        answered = bool(prediction) and status == "review"
        found = set(prediction["finding_ids"]) if answered else set()
        reviewed += answered
        missing += not prediction
        abstained += status == "insufficient_context"
        failed += status == "error"
        tp += len(wanted & found)
        fp += len(found - wanted)
        fn += len(wanted - found)
        if not wanted:
            controls += 1
            reviewed_controls += answered
            control_fp += bool(found)
        if answered and prediction.get("remediation_valid") is not None:
            assessed += 1
            remedied += prediction["remediation_valid"] is True

    def ratio(a: int, b: int) -> float | None:
        return round(a / b, 4) if b else None

    return {
        "cases": len(cases),
        "reviewed": reviewed,
        "missing": missing,
        "abstained": abstained,
        "errors": failed,
        "coverage": ratio(reviewed, len(cases)),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "control_cases": controls,
        "reviewed_controls": reviewed_controls,
        "control_false_positives": control_fp,
        "false_positive_rate": ratio(control_fp, reviewed_controls),
        "remediation_validity": ratio(remedied, assessed),
        "remediations_assessed": assessed,
        "remediation_coverage": ratio(assessed, reviewed),
    }


def evaluate(cases: list[dict[str, Any]], predictions: list[dict[str, Any]]) -> dict[str, Any]:
    expected = {case["id"] for case in cases}
    if not cases or len(expected) != len(cases):
        raise ValueError("empty or duplicate benchmark")
    supplied: dict[str, dict[str, Any]] = {}
    for prediction in predictions:
        key = prediction["case_id"]
        if key in supplied:
            raise ValueError(f"duplicate case id: {key}")
        supplied[key] = prediction
    unknown = sorted(set(supplied) - expected)
    if unknown:
        raise ValueError(f"unknown case ids: {', '.join(unknown)}")
    metrics = _score(cases, supplied)
    metrics["by_domain"] = {
        d: _score([c for c in cases if c["domain"] == d], supplied)
        for d in sorted({c["domain"] for c in cases})
    }
    for key in ("duration_ms", "input_tokens", "output_tokens", "cost_usd"):
        values = [p.get(key) for p in predictions]
        metrics[key] = (
            round(sum(x for x in values if isinstance(x, (int, float))), 8)
            if values and all(isinstance(v, (int, float)) for v in values)
            else None
        )
    return metrics
