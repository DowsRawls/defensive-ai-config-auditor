"""Reproducible, offline-first runs over explicitly selected case sets."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from time import perf_counter
from typing import Any

from . import __version__
from .analyzer import analyze_text
from .assistant import PROMPT_VERSION, ModelError, prepare, run_review
from .evaluator import evaluate, load_cases, validate_cases, validate_predictions
from .rules import RULESET_VERSION

SPLITS = ("all", "development", "regression", "holdout", "control")
ROOT = Path(__file__).parent
if not (ROOT / "schemas").is_dir():
    ROOT = ROOT.parents[1]
SCHEMAS = ROOT / "schemas"


def dataset(path: Path, split: str, limit: int | None = None) -> list[dict[str, Any]]:
    if split not in SPLITS or validate_cases(path, SCHEMAS / "case.schema.json"):
        raise ValueError("invalid split or benchmark")
    cases = load_cases(path)
    if split == "control":
        cases = [c for c in cases if not c["expected_findings"]]
    elif split == "development":
        cases = [c for c in cases if "holdout" not in c.get("tags", [])]
    elif split != "all":
        cases = [c for c in cases if split in c.get("tags", [])]
    if not cases or limit is not None and (type(limit) is not int or limit < 1):
        raise ValueError("empty split or invalid limit")
    return cases[:limit]


def run_cases(cases: list[dict[str, Any]], model: str) -> list[dict[str, Any]]:
    output = []
    for case in cases:
        started = perf_counter()
        text, domain = case["config"], case["domain"]
        prediction: dict[str, Any] = {"case_id": case["id"], "finding_ids": []}
        if model == "rules":
            result = analyze_text(text, domain)
            prediction["finding_ids"] = sorted({f["id"] for f in result["findings"]})
        else:
            if not model.startswith("ollama:"):
                raise ValueError("benchmark supports local inference only")
            try:
                packet = prepare(
                    {"model": model, "domain": domain, "text": text, "language": "en", "mode": "compare"},
                    [model],
                )
                response = run_review({**packet, "confirm": True}, [model])
                for k in ("input_tokens", "output_tokens", "cost_usd"):
                    prediction[k] = response[k]
                for k in ("decision", "confidence", "finding_ids"):
                    prediction[k] = response["result"][k]
            except ModelError:
                prediction["decision"] = "error"
        prediction["duration_ms"] = round((perf_counter() - started) * 1000, 3)
        output.append(prediction)
    return output


def compare(cases: list[dict[str, Any]], split: str, runs: dict[str, Any]) -> dict[str, Any]:
    known = {c["id"] for c in cases}
    output: dict[str, Any] = {}
    for name, predictions in runs.items():
        errors = validate_predictions(predictions, SCHEMAS / "predictions.schema.json", known)
        if errors:
            raise ValueError("invalid predictions or mismatched split")
        metrics = evaluate(cases, predictions)
        # Keep user notes and arbitrary model prose out of comparative reports.
        rows = [{k: v for k, v in p.items() if k != "notes"} for p in predictions]
        output[name] = {"metrics": metrics, "predictions": rows}
    return {
        "version": 1,
        "auditor": __version__,
        "split": split,
        "case_count": len(cases),
        "dataset_sha256": sha256(json.dumps(cases, sort_keys=True).encode()).hexdigest(),
        "ruleset_version": RULESET_VERSION,
        "prompt_version": PROMPT_VERSION,
        "parameters": {"mode": "compare", "temperature": 0, "max_output_tokens": 900},
        "created_at": datetime.now(UTC).isoformat(),
        "runs": output,
    }


def dashboard_benchmark(payload: dict[str, Any]) -> dict[str, Any]:
    split = payload.get("split", "development")
    external = payload.get("runs", {})
    if not isinstance(external, dict) or len(external) > 5 or "rules" in external:
        raise ValueError("invalid comparison")
    cases = dataset(ROOT / "benchmark", split)
    return compare(cases, split, {"rules": run_cases(cases, "rules"), **external})
