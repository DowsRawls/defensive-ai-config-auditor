from __future__ import annotations

from collections.abc import Sequence
from itertools import islice
from pathlib import Path
from typing import Any

from .engine import AnalysisError as AnalysisError
from .engine import findings as match_findings
from .engine import parse
from .rules import DOMAINS as DOMAINS
from .rules import RULESET_VERSION, rules_for_domain

MAX_CONFIG_BYTES = 1_000_000
MAX_SCAN_FILES = 1_000


def _read_config(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            raise AnalysisError(f"configuration exceeds {MAX_CONFIG_BYTES} bytes")
        return path.read_text(encoding="utf-8")
    except AnalysisError:
        raise
    except (OSError, UnicodeError) as exc:
        raise AnalysisError(f"could not read configuration: {exc}") from exc


def _resolve_rules(domain: str, selected_rules: Sequence[str] | None) -> tuple[str, ...]:
    available = rules_for_domain(domain)
    if selected_rules is None:
        return available
    if not selected_rules:
        raise AnalysisError("at least one --rule is required for explicit rule selection")
    duplicates = sorted({rule_id for rule_id in selected_rules if selected_rules.count(rule_id) > 1})
    if duplicates:
        raise AnalysisError(f"duplicate rule IDs: {', '.join(duplicates)}")
    unknown = sorted(set(selected_rules) - set(available))
    if unknown:
        raise AnalysisError(f"rules are not available for domain {domain}: {', '.join(unknown)}")
    return tuple(sorted(selected_rules))


def analyze_file(
    path: Path,
    domain: str,
    selected_rules: Sequence[str] | None = None,
) -> dict[str, Any]:
    if domain not in DOMAINS:
        raise AnalysisError(f"unsupported domain: {domain}")
    enabled_rules = _resolve_rules(domain, selected_rules)
    return analyze_text(_read_config(path), domain, str(path), enabled_rules)


def analyze_text(
    text: str,
    domain: str,
    filename: str = "configuration",
    selected_rules: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Analyze bounded in-memory input without persisting it."""
    if "\x00" in text or not text.strip():
        raise AnalysisError("expected non-empty text without NUL bytes")
    if len(text.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise AnalysisError(f"configuration exceeds {MAX_CONFIG_BYTES} bytes")
    if domain not in DOMAINS:
        raise AnalysisError(f"unsupported domain: {domain}")
    enabled_rules = _resolve_rules(domain, selected_rules)
    findings = list(match_findings(parse(text, domain), enabled_rules))
    findings.sort(key=lambda f: ({"high": 0, "medium": 1, "low": 2}[f["severity"]], f["lines"][0], f["id"]))
    return {
        "file": filename,
        "domain": domain,
        "report_version": 2,
        "ruleset_version": RULESET_VERSION,
        "enabled_rules": list(enabled_rules),
        "findings_count": len(findings),
        "findings": findings,
        "advisory_only": True,
    }


def scan_directory(
    root: Path,
    domain: str,
    pattern: str,
    max_files: int = 100,
    selected_rules: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Analyze a bounded, explicitly selected set of files below a directory."""
    if domain not in DOMAINS:
        raise AnalysisError(f"unsupported domain: {domain}")
    enabled_rules = _resolve_rules(domain, selected_rules)
    if not 1 <= max_files <= MAX_SCAN_FILES:
        raise AnalysisError(f"max_files must be between 1 and {MAX_SCAN_FILES}")
    if not pattern or Path(pattern).is_absolute() or ".." in Path(pattern).parts:
        raise AnalysisError("pattern must be a non-empty relative glob without '..'")
    try:
        if not root.is_dir():
            raise AnalysisError("scan root must be a directory")
        if root.is_symlink():
            raise AnalysisError("scan root must not be a symbolic link")
        resolved_root = root.resolve(strict=True)
        candidates = sorted(
            islice((path for path in root.glob(pattern) if path.is_file()), max_files + 1),
            key=lambda path: path.as_posix(),
        )
    except AnalysisError:
        raise
    except (OSError, ValueError) as exc:
        raise AnalysisError(f"could not enumerate scan root: {exc}") from exc

    if len(candidates) > max_files:
        raise AnalysisError(
            f"pattern matched at least {len(candidates)} files, exceeding max_files={max_files}"
        )

    reports: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in candidates:
        relative = path.relative_to(root).as_posix()
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(resolved_root)
            if path.is_symlink():
                raise AnalysisError("symbolic links are not scanned")
            report = analyze_file(path, domain, enabled_rules)
        except (AnalysisError, OSError, ValueError) as exc:
            errors.append({"file": relative, "error": str(exc)})
            continue
        report["file"] = relative
        reports.append(report)

    return {
        "root": str(root),
        "domain": domain,
        "report_version": 2,
        "ruleset_version": RULESET_VERSION,
        "enabled_rules": list(enabled_rules),
        "pattern": pattern,
        "matched_files": len(candidates),
        "analyzed_files": len(reports),
        "failed_files": len(errors),
        "findings_count": sum(report["findings_count"] for report in reports),
        "reports": reports,
        "errors": errors,
        "advisory_only": True,
    }
