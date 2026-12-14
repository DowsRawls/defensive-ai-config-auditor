"""Local advisory dashboard; submitted configurations are never persisted."""

from __future__ import annotations

import argparse
import json
import sqlite3
from difflib import unified_diff
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .analyzer import MAX_CONFIG_BYTES, analyze_text
from .assistant import prepare, proposal, run_review
from .baseline import _validate_report
from .benchmarking import dashboard_benchmark
from .reporting import to_html, to_sarif
from .rules import rules_report
from .workspace import History, analyze_batch

ASSETS = Path(__file__).with_name("static")
MAX_REQUEST_BYTES = MAX_CONFIG_BYTES * 6 + 4096


class DashboardHandler(BaseHTTPRequestHandler):
    models: list[str] = []
    history: History | None = None
    assets = {
        "/": ("index.html", "text/html"),
        "/dashboard.css": ("dashboard.css", "text/css"),
        "/dashboard.js": ("dashboard.js", "text/javascript"),
    }

    def log_message(self, format: str, *args: object) -> None:
        pass  # Never log submitted content or filenames.

    def _send(self, status: int, data: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status: int, value: object) -> None:
        self._send(status, json.dumps(value, ensure_ascii=False).encode("utf-8"), "application/json")

    def do_GET(self) -> None:
        if self.path == "/api/health":
            self._json(
                200,
                {
                    "status": "ok",
                    "advisory_only": True,
                    "history": self.history is not None,
                    "models": self.models,
                },
            )
        elif self.path == "/api/rules":
            self._json(200, rules_report())
        elif self.path in self.assets:
            filename, content_type = self.assets[self.path]
            self._send(200, (ASSETS / filename).read_bytes(), content_type)
        else:
            self._json(404, {"error": "Ресурс не найден."})

    def _post(self, payload: dict[str, Any]) -> object:
        if self.path == "/api/benchmark":
            return dashboard_benchmark(payload)
        history = self.history
        if self.path == "/api/preview":
            return prepare(payload, self.models)
        if self.path == "/api/review":
            return run_review(payload, self.models)
        if self.path == "/api/proposal":
            return proposal(payload)
        if self.path == "/api/analyze":
            if set(payload) - {"text", "domain", "filename"}:
                raise ValueError("invalid fields")
            text, domain = payload.get("text"), payload.get("domain")
            filename = payload.get("filename", "configuration")
            if (
                not isinstance(text, str)
                or not isinstance(domain, str)
                or not isinstance(filename, str)
                or len(filename) > 255
            ):
                raise ValueError("invalid input")
            return analyze_text(text, domain, filename)
        if self.path == "/api/batch":
            result = analyze_batch(payload)
            if payload.get("save") is True:
                if not history:
                    raise ValueError("storage disabled")
                result["history_id"] = history.save(payload.get("project", ""), result)
            return result
        if self.path == "/api/export":
            report = _validate_report(payload.get("report"))
            return {"content": to_sarif(report) if payload.get("format") == "sarif" else to_html(report)}
        if self.path == "/api/diff":
            a, b = payload["before"], payload["after"]
            if not isinstance(a, str) or not isinstance(b, str) or max(len(a), len(b)) > 100000:
                raise ValueError("diff too large")
            if a.count("\n") + b.count("\n") > 10000:
                raise ValueError("too many lines")
            return {
                "diff": "\n".join(
                    unified_diff(a.splitlines(), b.splitlines(), "before", "after", lineterm="")
                )
            }
        if history:
            if self.path == "/api/history":
                return {"items": history.recent()}
            if type(payload.get("id")) is not int or not history.path.exists():
                raise ValueError("invalid record")
            if self.path == "/api/load":
                return history.read(payload["id"])
            if self.path == "/api/delete" and payload.get("confirm") is True:
                history.delete(payload["id"])
                return {"deleted": True}
            if self.path == "/api/compare" and type(payload.get("before")) is int:
                return history.compare(payload["before"], payload["id"])
        raise ValueError("invalid operation")

    def _reject(self, status: int, reason: str) -> None:
        # Windows can reset a connection when a rejected POST body is still queued.
        # Drain only a bounded chunk without trusting the declared length.
        self.close_connection = True
        self.connection.settimeout(0.05)
        try:
            self.rfile.read1(65536)
        except OSError:
            pass
        self._json(status, {"error": reason})

    def do_POST(self) -> None:
        if self.path not in {
            "/api/analyze",
            "/api/batch",
            "/api/export",
            "/api/diff",
            "/api/benchmark",
            "/api/preview",
            "/api/review",
            "/api/proposal",
            "/api/load",
            "/api/history",
            "/api/delete",
            "/api/compare",
        }:
            self._reject(404, "not found")
            return
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")
        if host.split(":")[0] not in {"127.0.0.1", "localhost"} or (origin and origin != "http://" + host):
            self._reject(403, "local requests only")
            return
        if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            self._reject(415, "application/json required")
            return
        try:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._reject(400, "length")
                return
            if not 0 < length <= MAX_REQUEST_BYTES:
                self._reject(413, "size")
                return
            self.connection.settimeout(15)
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError("invalid request")
            result = self._post(payload)
            encoded = json.dumps(result, ensure_ascii=False).encode("utf-8")
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
            self._json(400, {"error": "invalid input"})
            return
        except sqlite3.Error:
            self._json(503, {"error": "history unavailable"})
            return
        except OSError:
            self._json(408, {"error": "timeout"})
            return
        self._send(200, encoded, "application/json")


def main() -> None:
    parser = argparse.ArgumentParser(description="Local configuration review dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--history", type=Path, help="Enable explicit saves to a local SQLite file")
    parser.add_argument("--ollama-model", action="append", default=[])
    parser.add_argument("--cloud-model", action="append", default=[])
    args = parser.parse_args()
    DashboardHandler.models = ["ollama:" + m for m in args.ollama_model] + [
        "cloud:" + m for m in args.cloud_model
    ]
    if args.history:
        DashboardHandler.history = History(args.history)
    server = ThreadingHTTPServer((args.host, args.port), DashboardHandler)
    print(f"Dashboard: http://{args.host}:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
