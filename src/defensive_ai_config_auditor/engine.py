"""Build bounded, in-memory scopes and match declarative configuration rules."""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass, field
from hashlib import sha256
from typing import Any

import yaml
from yaml.nodes import MappingNode, Node, SequenceNode

from .nginx import parse_blocks
from .rules import get_rule


class AnalysisError(ValueError):
    """The input cannot be reviewed reliably."""


@dataclass
class Scope:
    target: str = ""
    start: int = 1
    values: dict[str, Any] = field(default_factory=dict)
    marks: dict[str, int] = field(default_factory=dict)
    volume_lines: list[int] = field(default_factory=list)
    directives: list[tuple[str, list[str], int]] = field(default_factory=list)
    upload: bool = False


def _mapping(node: Node | None) -> dict[str, tuple[Node, Node]]:
    if not isinstance(node, MappingNode):
        return {}
    return {str(k.value): (k, v) for k, v in node.value}


class _Loader(yaml.SafeLoader):
    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            self.aliases += 1
            if self.aliases > 64:
                raise AnalysisError("YAML alias limit exceeded")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: Any, deep: bool = False) -> Any:
        keys = [k.value for k, _ in node.value if isinstance(k, yaml.ScalarNode)]
        if len(set(keys)) != len(keys):
            raise AnalysisError(f"duplicate YAML key near line {node.start_mark.line + 1}")
        return super().construct_mapping(node, deep)

    def flatten_mapping(self, node: Any) -> None:
        # Count expanded entries across merge operations, including nested aliases.
        super().flatten_mapping(node)
        self.merged_entries += len(node.value)
        if self.merged_entries > 100_000:
            raise AnalysisError("expanded YAML mapping limit exceeded")

    aliases = 0
    merged_entries = 0


def _yaml(text: str, domain: str) -> list[Scope]:
    loader = None
    try:
        loader = _Loader(text)
        tree = loader.get_single_node()
        root = loader.construct_document(tree) if tree else None
    except AnalysisError:
        raise
    except (yaml.YAMLError, RecursionError, ValueError, TypeError, OverflowError) as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        label = "Docker Compose" if domain == "docker" else domain
        raise AnalysisError(f"invalid {label} YAML{where}") from None
    finally:
        if loader:
            loader.dispose()
    if not isinstance(root, dict):
        raise AnalysisError("expected a YAML mapping")
    if domain == "permissions":
        mode_node = _mapping(tree).get("mode")
        if (
            not mode_node
            or not isinstance(mode_node[1], yaml.ScalarNode)
            or not re.fullmatch("[0-7]{3,4}", mode_node[1].value)
        ):
            raise AnalysisError("expected a regular file with three or four octal digits")
        mode = int(mode_node[1].value, 8)
        return [Scope(values={"mode": mode}, marks={"mode": _mapping(tree)["mode"][0].start_mark.line + 1})]
    if domain == "kubernetes":
        fields = ["spec"]
        if root.get("kind") in {"Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet"}:
            fields += ["template", "spec"]
        elif root.get("kind") != "Pod":
            raise AnalysisError("expected a Pod or supported workload")
        for key in fields:
            root = root.get(key)
            if not isinstance(root, dict):
                raise AnalysisError("missing pod specification")
            tree = _mapping(tree)[key][1]
        return [Scope(values=root, marks={k: v[0].start_mark.line + 1 for k, v in _mapping(tree).items()})]
    if not isinstance(root.get("services"), dict):
        raise AnalysisError("Docker Compose input must contain a services mapping")
    services = _mapping(_mapping(tree)["services"][1])
    scopes = []
    for name, service in root["services"].items():
        target = str(name)
        if (
            not isinstance(service, dict)
            or target not in services
            or not re.fullmatch(r"[a-zA-Z0-9._-]+", target)
        ):
            raise AnalysisError("invalid Compose service name or mapping")
        key_node, service_node = services[target]
        entries = _mapping(service_node)
        marks = {k: v[0].start_mark.line + 1 for k, v in entries.items()}
        volumes = entries.get("volumes")
        lines = []
        if volumes and isinstance(volumes[1], SequenceNode):
            lines = [item.start_mark.line + 1 for item in volumes[1].value]
        scopes.append(Scope(target, key_node.start_mark.line + 1, service, marks, lines))
    return scopes


def _settings(text: str, domain: str) -> list[Scope]:
    scope = Scope()
    scopes = [scope]
    service = False
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if domain == "systemd" and line.startswith("["):
            service = line == "[Service]"
            continue
        if domain == "systemd" and not service:
            continue
        if domain in ("systemd", "postgresql"):
            key, sep, value = line.partition("=")
            if not sep and domain == "postgresql":
                key, sep, value = line.replace("\t", " ").partition(" ")
            if not sep:
                continue
            key = key.strip()
            if domain == "postgresql":
                key = key.lower()
                value = value.split("#", 1)[0]
            value = value.strip().strip("\"'")
        else:
            if domain == "linux":
                line = re.sub(r"^(\S+?)\s*=\s*", r"\1 ", line, count=1)
            try:
                fields = shlex.split(line, comments=True, posix=True)
            except ValueError:
                raise AnalysisError(f"invalid quoting at line {line_no}") from None
            if len(fields) < 2:
                continue
            key = fields[0].lower()
            value = fields[1]
            if domain == "linux":
                if key == "match":
                    target = sha256(" ".join(fields).encode()).hexdigest()[:12]
                    scope = Scope(f"match-{target}", line_no)
                    scopes.append(scope)
                    continue
                if key in scope.values:
                    continue
            if domain == "dockerfile":
                key = key.upper()
                if key == "FROM":
                    scope.values.clear()
                    scope.marks.clear()
                    value = next((w for w in fields[1:] if not w.startswith("--")), "")
                if key == "USER":
                    value = value.split(":", 1)[0]
        scope.values[key] = value
        scope.marks[key] = line_no
    if domain == "systemd" and not scope.values:
        raise AnalysisError("missing [Service] settings")
    if domain == "dockerfile" and "FROM" not in scope.values:
        raise AnalysisError("expected a Dockerfile FROM instruction")
    return scopes


def parse(text: str, domain: str) -> list[Scope]:
    if domain in ("docker", "permissions", "kubernetes"):
        return _yaml(text, domain)
    if domain == "nginx":
        try:
            blocks = parse_blocks(text)
        except ValueError as exc:
            raise AnalysisError(str(exc)) from None
        return [
            Scope(
                b.target,
                b.line,
                directives=b.directives,
                upload=b.upload and not b.has("client_max_body_size"),
            )
            for b in blocks
        ]
    return _settings(text, domain)


def _socket(volume: Any) -> bool:
    if isinstance(volume, str):
        parts = volume.split(":")
        return len(parts) >= 2 and parts[0] == "/var/run/docker.sock" and "ro" not in parts[-1].split(",")
    return (
        isinstance(volume, dict)
        and volume.get("source") == "/var/run/docker.sock"
        and volume.get("read_only") not in (True, "true")
    )


def _lines(scope: Scope, rule: dict[str, str]) -> list[int]:
    key, test = rule["field"], rule["match"]
    values = scope.values
    raw = values.get(key)
    value = str(raw).lower() if isinstance(raw, (str, bool, int)) else ""
    start = scope.marks.get(key, scope.start)
    options = set(test.lower().split(","))
    if rule["domain"] == "nginx":
        if test == "@upload":
            return [n for k, _, n in scope.directives if k == "proxy_pass" and scope.upload]
        return [
            n for k, args, n in scope.directives if k == key and any(a.lower() in options for a in args)
        ]
    if test == "@socket":
        if not isinstance(raw, list):
            return []
        return [
            scope.volume_lines[i] if i < len(scope.volume_lines) else start
            for i, volume in enumerate(raw)
            if _socket(volume)
        ]
    if test == "@ssh":
        if value == "yes" and str(values.get("passwordauthentication")).lower() == "yes":
            return [start, scope.marks["passwordauthentication"]]
        return []
    if test == "@service":
        start = scope.marks.get(key, scope.marks.get("ExecStart", scope.start))
        match = "ExecStart" in values and (
            value in {"0", "root"}
            or (not value and str(values.get("DynamicUser")).lower() not in {"yes", "true", "1", "on"})
        )
    elif test == "@root":
        match = value.split(":", 1)[0] in {"", "0", "root"}
    elif test == "@writable":
        match = value != "true"
    elif test == "@latest":
        match = value.endswith(":latest")
    elif rule["domain"] == "permissions":
        assert isinstance(raw, int)
        match = not raw & 0o400 if test == "@no400" else bool(raw & int(test[1:], 8))
    elif isinstance(raw, list):
        match = any(str(v).lower().replace(":", "=", 1) in options for v in raw if isinstance(v, str))
    else:
        match = value in options
    return [start] if match else []


def findings(scopes: list[Scope], enabled: tuple[str, ...]) -> Iterator[dict[str, Any]]:
    rules = [get_rule(rule_id) for rule_id in enabled]
    count = 0
    for scope in scopes:
        for rule in rules:
            lines = _lines(scope, rule)
            if lines:
                count += 1
                if count > 10000:
                    raise AnalysisError("too many findings in configuration")
                yield {
                    "id": rule["id"],
                    "severity": rule["severity"],
                    "evidence": rule["applies"],
                    "remediation": rule["remediation"],
                    "lines": sorted(set(lines)),
                    **({"target": scope.target} if scope.target else {}),
                }
