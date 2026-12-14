from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Sequence

import yaml
from yaml.nodes import MappingNode, Node, SequenceNode

from .nginx import parse_blocks
from .rules import RULESET_VERSION, get_rule, rules_for_domain

MAX_CONFIG_BYTES = 1_000_000
MAX_SCAN_FILES = 1_000
DOMAINS = ("docker", "nginx", "linux")


class AnalysisError(ValueError):
    """Raised when an input cannot be safely analyzed."""


def _finding(
    finding_id: str,
    evidence: str,
    lines: list[int],
    target: str = "",
) -> dict[str, Any]:
    rule = get_rule(finding_id)
    finding: dict[str, Any] = {
        "id": finding_id,
        "severity": rule["severity"],
        "evidence": evidence,
        "remediation": rule["remediation"],
    }
    if target:
        finding["target"] = target
    finding["lines"] = sorted(set(lines))
    return finding


def _mapping_entries(node: Node | None) -> dict[str, tuple[Node, Node]]:
    if not isinstance(node, MappingNode):
        return {}
    return {str(key.value): (key, value) for key, value in node.value}


def _docker_source_lines(text: str) -> tuple[dict[str, dict[str, int]], dict[str, list[int]]]:
    """Collect source marks without constructing unsafe YAML objects."""
    document_node = yaml.compose(text, Loader=yaml.SafeLoader)
    services_entry = _mapping_entries(document_node).get("services")
    if services_entry is None or not isinstance(services_entry[1], MappingNode):
        return {}, {}

    service_lines: dict[str, dict[str, int]] = {}
    volume_lines: dict[str, list[int]] = {}
    for service_key, service_node in services_entry[1].value:
        name = str(service_key.value)
        properties = _mapping_entries(service_node)
        service_lines[name] = {"service": service_key.start_mark.line + 1}
        for property_name in ("privileged", "user", "read_only"):
            entry = properties.get(property_name)
            if entry is not None:
                service_lines[name][property_name] = entry[0].start_mark.line + 1
        volumes_entry = properties.get("volumes")
        if volumes_entry is not None and isinstance(volumes_entry[1], SequenceNode):
            volume_lines[name] = [item.start_mark.line + 1 for item in volumes_entry[1].value]
    return service_lines, volume_lines


def _match_line(text: str, match: re.Match[str]) -> int:
    return text.count("\n", 0, match.start()) + 1


def _read_config(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            raise AnalysisError(f"configuration exceeds {MAX_CONFIG_BYTES} bytes")
        return path.read_text(encoding="utf-8")
    except AnalysisError:
        raise
    except (OSError, UnicodeError) as exc:
        raise AnalysisError(f"could not read configuration: {exc}") from exc


def _analyze_docker(text: str) -> list[dict[str, Any]]:
    try:
        document = yaml.safe_load(text)
        service_lines, volume_lines = _docker_source_lines(text)
    except (yaml.YAMLError, RecursionError, ValueError, OverflowError) as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise AnalysisError(f"invalid Docker Compose YAML{where}") from None
    if not isinstance(document, dict) or not isinstance(document.get("services"), dict):
        raise AnalysisError("Docker Compose input must contain a services mapping")

    findings: list[dict[str, Any]] = []
    for name, service in document["services"].items():
        if not isinstance(service, dict) or not re.fullmatch(r"[a-zA-Z0-9._-]+", str(name)):
            raise AnalysisError("expected a Compose service mapping with a valid name")
        target = str(name)
        marks = service_lines.get(target, {})
        start = marks.get("service", 1)
        if service.get("privileged") is True:
            findings.append(_finding("privileged-container", "privileged: true", [marks.get("privileged", start)], target))
        user = str(service.get("user") or "").split(":", 1)[0]
        if user in {"", "0", "root"}:
            findings.append(_finding("root-user-default", "root or no explicit user", [marks.get("user", start)], target))
        if service.get("read_only") is not True:
            findings.append(_finding("writable-root-filesystem", "read_only is not true", [marks.get("read_only", start)], target))
        socket_lines = []
        volumes = service.get("volumes", [])
        if isinstance(volumes, list):
            locations = volume_lines.get(target, [])
            for idx, volume in enumerate(volumes):
                if isinstance(volume, str):
                    fields = volume.split(":")
                    writable = fields[0] == "/var/run/docker.sock" and "ro" not in fields[-1].split(",")
                else:
                    writable = isinstance(volume, dict) and volume.get("source") == "/var/run/docker.sock" and volume.get("read_only") is not True
                if writable:
                    socket_lines.append(locations[idx] if idx < len(locations) else start)
        if socket_lines:
            findings.append(_finding("writable-docker-socket", "writable Docker socket", socket_lines, target))
    return findings


def _active_lines(text: str) -> str:
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def _analyze_nginx(text: str) -> list[dict[str, Any]]:
    try:
        blocks = parse_blocks(text)
    except ValueError as exc:
        raise AnalysisError(str(exc)) from None
    findings = []
    for block in blocks:
        legacy = [line for key, args, line in block.directives
                  if key == "ssl_protocols" and {"TLSv1", "TLSv1.1"}.intersection(args)]
        listing = [line for key, args, line in block.directives if key == "autoindex" and args == ["on"]]
        if legacy:
            findings.append(_finding("legacy-tls-protocols", "ssl_protocols includes legacy TLS", legacy, block.target))
        if listing:
            findings.append(_finding("directory-listing-enabled", "active directive: autoindex on;", listing, block.target))
    return findings


def _analyze_linux(text: str) -> list[dict[str, Any]]:
    active = _active_lines(text)
    findings: list[dict[str, Any]] = []
    root_login = re.search(r"(?im)^[ \t]*PermitRootLogin[ \t]+yes[ \t]*$", active)
    password_login = re.search(r"(?im)^[ \t]*PasswordAuthentication[ \t]+yes[ \t]*$", active)
    if root_login and password_login:
        findings.append(_finding(
            "root-password-ssh-login",
            "PermitRootLogin yes and PasswordAuthentication yes are both active",
            [_match_line(active, root_login), _match_line(active, password_login)],
        ))
    return findings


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
        raise AnalysisError(
            f"rules are not available for domain {domain}: {', '.join(unknown)}"
        )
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
    analyzers = {
        "docker": _analyze_docker,
        "nginx": _analyze_nginx,
        "linux": _analyze_linux,
    }
    findings = [
        finding for finding in analyzers[domain](text) if finding["id"] in enabled_rules
    ]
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
            (path for path in root.glob(pattern) if path.is_file()),
            key=lambda path: path.as_posix(),
        )
    except AnalysisError:
        raise
    except (OSError, ValueError) as exc:
        raise AnalysisError(f"could not enumerate scan root: {exc}") from exc

    if len(candidates) > max_files:
        raise AnalysisError(
            f"pattern matched {len(candidates)} files, exceeding max_files={max_files}"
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
