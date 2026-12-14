"""Opt-in review. The only model input is a bounded projection of recognized settings."""

from __future__ import annotations

import hmac
import json
import os
import secrets
from threading import BoundedSemaphore
from time import perf_counter
from typing import Any
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from jsonschema import Draft202012Validator

from .analyzer import analyze_text
from .engine import _socket, parse
from .rules import get_rule

PROMPT_VERSION = 1
_KEY = secrets.token_bytes(32)
_GATE = BoundedSemaphore(1)
SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "decision": {"type": "string", "enum": ["review", "insufficient_context"]},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "finding_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 100},
        "explanation": {"type": "string", "maxLength": 3000},
        "recommendation": {"type": "string", "maxLength": 3000},
    },
    "required": ["decision", "confidence", "finding_ids", "explanation", "recommendation"],
}


class ModelError(ValueError):
    """No provider response, credentials or raw input belong in a diagnostic."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _projection(text: str, domain: str, rules: list[dict[str, str]]) -> list[dict[str, Any]]:
    # No comments, filenames, custom keys, identifiers, paths, URLs or user strings leave here.
    permitted = {
        "yes",
        "no",
        "true",
        "false",
        "on",
        "off",
        "root",
        "0",
        "1",
        "-1",
        "tlsv1.2",
        "tlsv1.3",
        "strict",
    }
    for rule in rules:
        if not rule["match"].startswith("@"):
            permitted.update(rule["match"].lower().split(","))
    allowed = {r["field"] for r in rules} | {
        "passwordauthentication",
        "DynamicUser",
        "ExecStart",
        "proxy_pass",
    }
    scopes = parse(text, domain)
    if len(scopes) > 80:
        raise ModelError("too many scopes")
    result = []
    for scope in scopes:
        settings: dict[str, Any] = {}
        pairs = [(key, val) for key, val in scope.values.items() if key in allowed]
        pairs.extend((key, args) for key, args, _ in scope.directives if key in allowed)
        for key, value in pairs:
            vals = value if isinstance(value, list) else [value]
            if key == "mode" and domain == "permissions":
                settings[key] = f"{value:04o}"
            elif key == "volumes":
                settings[key] = ["writable Docker socket" if any(_socket(v) for v in vals) else "other"]
            elif key == "FROM":
                settings[key] = ["latest" if str(value).lower().endswith(":latest") else "other"]
            else:
                tokens = []
                for item in vals[:30]:
                    token = str(item).lower() if isinstance(item, (str, bool, int)) else ""
                    if key in {"USER", "user"}:
                        token = token.split(":", 1)[0]
                    if key == "security_opt":
                        token = token.replace(":", "=", 1)
                    tokens.append(token if token in permitted else "<other>")
                settings.setdefault(key, []).extend(tokens)
        if domain == "nginx":
            settings["upload_without_local_or_parent_limit"] = scope.upload
        result.append(settings)
    return result


def _sign(request: dict[str, Any]) -> str:
    return hmac.new(_KEY, json.dumps(request, sort_keys=True).encode(), "sha256").hexdigest()


def prepare(payload: dict[str, Any], models: list[str]) -> dict[str, Any]:
    model = payload.get("model")
    language = payload.get("language", "ru")
    mode = payload.get("mode", "assist")
    if (
        model not in models
        or language not in ("ru", "de", "en")
        or mode not in ("assist", "compare")
        or not isinstance(payload.get("text"), str)
        or not isinstance(payload.get("domain"), str)
    ):
        raise ModelError("invalid review")
    text, domain = payload["text"], payload["domain"]
    enabled = payload.get("rules")
    if enabled is not None and (
        not isinstance(enabled, list) or len(enabled) > 100 or any(not isinstance(k, str) for k in enabled)
    ):
        raise ModelError("invalid selection")
    report = analyze_text(text, domain, selected_rules=enabled)
    rules = [get_rule(key) for key in report["enabled_rules"]]
    data: dict[str, Any] = {
        "domain": domain,
        "scopes": _projection(text, domain, rules),
        "catalog": {r["id"]: r["applies"] for r in rules},
    }
    if mode == "assist":
        data["rule_findings"] = sorted({item["id"] for item in report["findings"]})
    instruction = (
        "You are a defensive configuration reviewer. Assess only supplied facts against the policy catalog. "
        "Return a JSON object with decision (review or insufficient_context), confidence (0 to 1), "
        "finding_ids (catalog IDs only), explanation and recommendation. An empty list means no relevant finding. "
        "The value <other> is redacted. Do not infer hidden data. State missing context. "
        "Give concise human review guidance only. Do not output commands or patches. "
        "Write explanation and recommendation in "
        + {"ru": "Russian", "en": "English", "de": "German"}[language]
        + "."
    )
    request = {
        "model": model,
        "prompt_version": PROMPT_VERSION,
        "messages": [
            {"role": "system", "content": instruction},
            {"role": "user", "content": json.dumps(data, ensure_ascii=False, sort_keys=True)},
        ],
    }
    if len(request["messages"][1]["content"]) > 24000:
        raise ModelError("projection too large")
    return {"request": request, "digest": _sign(request)}


def _transport(model: str, messages: list[dict[str, str]]) -> tuple[str, int, int]:
    provider, name = model.split(":", 1)
    body: dict[str, Any] = {"model": name, "messages": messages, "stream": False}
    headers = {"Content-Type": "application/json"}
    if provider == "ollama":
        url = "http://127.0.0.1:11434/api/chat"
        body.update(format=SCHEMA, options={"temperature": 0, "num_predict": 900}, think=False)
    elif provider == "cloud":
        url = os.environ.get("AUDITOR_CLOUD_URL", "https://api.openai.com/v1/chat/completions")
        parsed = urlparse(url)
        token = os.getenv("AUDITOR_API_KEY")
        if (
            not token
            or parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.query
            or parsed.fragment
        ):
            raise ModelError("cloud unavailable")
        headers["Authorization"] = "Bearer " + token
        body.update(response_format={"type": "json_object"}, max_completion_tokens=1200)
    else:
        raise ModelError("provider unavailable")
    req = Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    with build_opener(ProxyHandler({}), _NoRedirect()).open(req, timeout=90) as response:
        raw = response.read(256001)
    if len(raw) > 256000:
        raise ModelError("provider response too large")
    data = json.loads(raw)
    if provider == "ollama":
        return data["message"]["content"], data.get("prompt_eval_count", 0), data.get("eval_count", 0)
    usage = data.get("usage") or {}
    return (
        data["choices"][0]["message"]["content"],
        usage.get("prompt_tokens", 0),
        usage.get("completion_tokens", 0),
    )


def run_review(payload: dict[str, Any], models: list[str]) -> dict[str, Any]:
    request = payload.get("request")
    if (
        not isinstance(request, dict)
        or request.get("model") not in models
        or payload.get("confirm") is not True
        or not hmac.compare_digest(_sign(request), str(payload.get("digest", "")))
    ):
        raise ModelError("review requires a confirmed preview")
    if not _GATE.acquire(blocking=False):
        raise ModelError("model busy")
    try:
        started = perf_counter()
        model = request["model"]
        raw, tin, tout = _transport(model, request["messages"])
        result = json.loads(raw)
        allowed = json.loads(request["messages"][1]["content"])["catalog"]
        if (
            not Draft202012Validator(SCHEMA).is_valid(result)
            or not set(result["finding_ids"]) <= set(allowed)
            or len(set(result["finding_ids"])) != len(result["finding_ids"])
            or not 0 <= result["confidence"] <= 1
        ):
            raise ModelError("invalid model output")
        cost = None
        if model.startswith("cloud:") and tin and tout:
            rates = json.loads(os.getenv("AUDITOR_RATES_JSON", "{}")).get(model)
            if rates:
                cost = round((tin * float(rates[0]) + tout * float(rates[1])) / 1_000_000, 8)
        return {
            "model": model,
            "duration_ms": round((perf_counter() - started) * 1000),
            "input_tokens": tin,
            "output_tokens": tout,
            "cost_usd": cost,
            "result": result,
        }
    except (ValueError, TypeError, KeyError, IndexError, OSError, AttributeError, ArithmeticError):
        raise ModelError("model unavailable or invalid response") from None
    finally:
        _GATE.release()


# Exact, reviewed text substitutions only. No model-supplied code is applied.
REPLACEMENTS = {
    "privileged-container": ("privileged: true", "privileged: false"),
    "writable-root-filesystem": ("read_only: false", "read_only: true"),
    "directory-listing-enabled": ("autoindex on;", "autoindex off;"),
    "nginx-server-version": ("server_tokens on;", "server_tokens off;"),
    "root-password-ssh-login": ("PermitRootLogin yes", "PermitRootLogin no"),
    "ssh-empty-passwords": ("PermitEmptyPasswords yes", "PermitEmptyPasswords no"),
    "unit-new-privileges": ("NoNewPrivileges=no", "NoNewPrivileges=yes"),
    "redis-no-protected-mode": ("protected-mode no", "protected-mode yes"),
}


def proposal(payload: dict[str, Any]) -> dict[str, Any]:
    text = payload["text"]
    if not isinstance(text, str) or len(text) > 100000:
        raise ValueError("invalid text")
    rules = payload.get("rules")
    if rules is not None and (
        not isinstance(rules, list) or len(rules) > 100 or any(not isinstance(k, str) for k in rules)
    ):
        raise ValueError("invalid rules")
    report = analyze_text(text, payload["domain"], selected_rules=rules)
    lines = text.splitlines(keepends=True)
    for finding in report["findings"]:
        if finding["id"] not in REPLACEMENTS:
            continue
        old, new = REPLACEMENTS[finding["id"]]
        for n in finding["lines"]:
            original = lines[n - 1]
            if original.strip() == old:
                lines[n - 1] = original.replace(old, new, 1)
    return {"text": "".join(lines)}
