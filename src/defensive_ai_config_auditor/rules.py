"""Versioned, declarative policies shipped with the application."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

RULESET_VERSION = 2
DOMAINS = (
    "docker",
    "nginx",
    "linux",
    "systemd",
    "permissions",
    "kubernetes",
    "dockerfile",
    "postgresql",
    "redis",
)
CONDITIONS = {
    "@socket": "A Docker socket bind source lacks read-only mode",
    "@root": "The user is omitted, root or UID 0",
    "@writable": "The service does not explicitly require a read-only filesystem",
    "@upload": "A proxied upload location has no explicit body limit in the supplied scopes",
    "@ssh": "PermitRootLogin and PasswordAuthentication are both yes in the same scope",
    "@service": "A system service has ExecStart without DynamicUser or an explicit non-root User",
    "@latest": "The final base image explicitly uses the latest tag",
    "@no400": "Owner read bit is absent",
}


def load_policies(folder: Path) -> dict[str, dict[str, str]]:
    """New equality policies need only a new JSON entry, never executable code."""
    result: dict[str, dict[str, str]] = {}
    for path in sorted(folder.glob("*.json")):
        pack = json.loads(path.read_text(encoding="utf-8"))
        domain = pack["domain"]
        for entry in pack["rules"]:
            key = entry["id"]
            condition = entry["match"]
            if key in result or domain not in DOMAINS or entry["severity"] not in {"low", "medium", "high"}:
                raise ValueError(f"Invalid or duplicate rule {key}")
            if domain == "permissions" and condition != "@no400":
                applies = f"Regular configuration file with mode bit {condition[1:]} set"
            elif condition.startswith("@"):
                applies = CONDITIONS[condition]
            else:
                applies = f"{entry['field']} matches one of [{condition}]"
            result[key] = {"domain": domain, "reference": pack["reference"], "applies": applies, **entry}
    return result


_RULES = load_policies(Path(__file__).with_name("policies"))


def get_rule(rule_id: str) -> dict[str, str]:
    return _RULES[rule_id].copy()


def rules_for_domain(domain: str) -> tuple[str, ...]:
    return tuple(sorted(key for key, rule in _RULES.items() if rule["domain"] == domain))


def rules_report() -> dict[str, Any]:
    rules = sorted(_RULES.values(), key=lambda rule: (rule["domain"], rule["id"]))
    return {
        "ruleset_version": RULESET_VERSION,
        "rules_count": len(rules),
        "rules": [r.copy() for r in rules],
        "advisory_only": True,
    }
