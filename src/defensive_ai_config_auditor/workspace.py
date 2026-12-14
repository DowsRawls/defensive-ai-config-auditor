"""Local report storage. Only analyzer output may be persisted."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .analyzer import AnalysisError, analyze_text
from .baseline import apply_baseline
from .reporting import summarize_report
from .rules import DOMAINS, RULESET_VERSION, rules_for_domain


def analyze_batch(payload: dict[str, Any]) -> dict[str, Any]:
    files = payload.get("files")
    domain = payload.get("domain")
    rules = payload.get("rules")
    if set(payload) - {"files", "domain", "rules", "project", "save", "overrides"}:
        raise ValueError("invalid fields")
    if not isinstance(files, list) or not 1 <= len(files) <= 20 or domain not in DOMAINS:
        raise ValueError("invalid batch")
    if rules is not None and (
        not isinstance(rules, list)
        or not rules
        or len(rules) > 1000
        or any(not isinstance(key, str) for key in rules)
        or len(set(rules)) != len(rules)
        or not set(rules) <= set(rules_for_domain(domain))
    ):
        raise ValueError("invalid rules")
    overrides = payload.get("overrides", {})
    if not isinstance(overrides, dict) or any(
        k not in (rules or rules_for_domain(domain)) or v not in ("low", "medium", "high")
        for k, v in overrides.items()
    ):
        raise ValueError("invalid severity settings")
    seen: set[str] = set()
    reports, errors = [], []
    for item in files:
        if not isinstance(item, dict) or set(item) != {"filename", "text"}:
            raise ValueError("invalid file")
        name, text = item["filename"], item["text"]
        if (
            not isinstance(name, str)
            or not 0 < len(name) <= 255
            or name in seen
            or not name.isprintable()
            or not isinstance(text, str)
        ):
            raise ValueError("invalid file")
        seen.add(name)
        try:
            analysis = analyze_text(text, domain, name, rules)
            for finding in analysis["findings"]:
                if finding["id"] in overrides:
                    finding["default_severity"] = finding["severity"]
                    finding["severity"] = overrides[finding["id"]]
            reports.append(analysis)
        except AnalysisError as exc:
            errors.append({"file": name, "error": str(exc)})
    result: dict[str, Any] = {
        "severity_overrides": overrides,
        "domain": domain,
        "pattern": "dashboard",
        "report_version": 2,
        "ruleset_version": RULESET_VERSION,
        "enabled_rules": sorted(rules or rules_for_domain(domain)),
        "matched_files": len(files),
        "analyzed_files": len(reports),
        "failed_files": len(errors),
        "reports": reports,
        "errors": errors,
        "findings_count": sum(r["findings_count"] for r in reports),
        "advisory_only": True,
    }
    result["summary"] = summarize_report(result)
    return result


class History:
    def __init__(self, path: Path):
        self.path = path

    def _open(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def save(self, project: str, report: dict[str, Any]) -> int:
        if not isinstance(project, str) or not 1 <= len(project.strip()) <= 80 or not project.isprintable():
            raise ValueError("invalid project")
        blob = json.dumps(report, ensure_ascii=False)
        if len(blob.encode()) > 10_000_000:
            raise ValueError("report exceeds history limit")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._open()) as conn, conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, created TEXT NOT NULL,
                domain TEXT NOT NULL, files INTEGER NOT NULL, failed INTEGER NOT NULL,
                total INTEGER NOT NULL, high INTEGER NOT NULL, report TEXT NOT NULL)""")
            cursor = conn.execute(
                """INSERT INTO audits(project,created,domain,files,failed,total,high,report)
                            VALUES(?,?,?,?,?,?,?,?)""",
                (
                    project.strip(),
                    datetime.now(UTC).isoformat(),
                    report["domain"],
                    report["matched_files"],
                    report["failed_files"],
                    report["findings_count"],
                    report["summary"]["by_severity"]["high"],
                    blob,
                ),
            )
            assert cursor.lastrowid is not None
            return cursor.lastrowid

    def recent(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        with closing(self._open()) as conn:
            return [
                dict(row)
                for row in conn.execute(
                    "SELECT id,project,created,domain,files,failed,total,high FROM audits ORDER BY id DESC LIMIT 500"
                )
            ]

    def read(self, record: int) -> dict[str, Any]:
        with closing(self._open()) as conn:
            row = conn.execute("SELECT project,report FROM audits WHERE id=?", (record,)).fetchone()
        if row is None:
            raise ValueError("unknown history item")
        return {"project": row["project"], "report": json.loads(row["report"])}

    def compare(self, before: int, after: int) -> dict[str, Any]:
        old, new = self.read(before), self.read(after)
        if old["project"] != new["project"]:
            raise ValueError("incompatible projects")
        current = new["report"]
        old_names, new_names = [
            {r["file"] for r in report["reports"] + report["errors"]} for report in (old["report"], current)
        ]
        if old_names != new_names or old["report"]["failed_files"]:
            raise ValueError("incompatible or incomplete baseline")
        result = apply_baseline(current, old["report"], str(before))
        result["summary"] = summarize_report(result)
        return result

    def delete(self, record: int) -> None:
        with closing(self._open()) as conn, conn:
            conn.execute("DELETE FROM audits WHERE id=?", (record,))
