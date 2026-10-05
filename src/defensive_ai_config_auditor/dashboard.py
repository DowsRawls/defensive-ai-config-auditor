"""Local advisory dashboard; submitted configurations are never persisted."""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .analyzer import AnalysisError, MAX_CONFIG_BYTES, analyze_text
from .rules import rules_report

ASSETS = Path(__file__).with_name("static")
MAX_REQUEST_BYTES = MAX_CONFIG_BYTES * 6 + 4096


class DashboardHandler(BaseHTTPRequestHandler):
    assets = {"/": ("index.html", "text/html"),
              "/dashboard.css": ("dashboard.css", "text/css"),
              "/dashboard.js": ("dashboard.js", "text/javascript")}

    def log_message(self, format: str, *args: object) -> None:
        pass  # Never log submitted content or filenames.

    def _send(self, status: int, data: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status: int, value: object) -> None:
        self._send(status, json.dumps(value, ensure_ascii=False).encode("utf-8"), "application/json")

    def do_GET(self) -> None:
        if self.path == "/api/health":
            self._json(200, {"status": "ok", "advisory_only": True})
        elif self.path == "/api/rules":
            self._json(200, rules_report())
        elif self.path in self.assets:
            filename, content_type = self.assets[self.path]
            self._send(200, (ASSETS / filename).read_bytes(), content_type)
        else:
            self._json(404, {"error": "Ресурс не найден."})

    def do_POST(self) -> None:
        if self.path != "/api/analyze":
            self._json(404, {"error": "Ресурс не найден."})
            return
        origin = self.headers.get("Origin")
        if origin and origin != "http://" + self.headers.get("Host", ""):
            self._json(403, {"error": "Запрос с другого сайта запрещён."})
            return
        if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            self._json(415, {"error": "Требуется application/json."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_REQUEST_BYTES:
                self._json(413, {"error": "Недопустимый размер запроса."})
                return
            self.connection.settimeout(10)
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict) or set(payload) - {"text", "domain", "filename"}:
                raise ValueError("Invalid request fields")
            text, domain = payload.get("text"), payload.get("domain")
            filename = payload.get("filename", "configuration")
            if not isinstance(text, str) or not text.strip():
                raise ValueError("Empty configuration")
            if not isinstance(domain, str) or not isinstance(filename, str) or len(filename) > 255:
                raise ValueError("Invalid domain or filename")
            report = analyze_text(text, domain, filename)
        except (ValueError, UnicodeError, AnalysisError, RecursionError):
            self._json(400, {"error": "Не удалось прочитать конфигурацию. Проверьте формат, выбранный тип и размер (до 1 МБ)."})
            return
        except OSError:
            self._json(408, {"error": "Время получения запроса истекло."})
            return
        self._json(200, report)


def main() -> None:
    parser = argparse.ArgumentParser(description="Local configuration review dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), DashboardHandler)
    print(f"Dashboard: http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
