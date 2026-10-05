from __future__ import annotations

import json
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from http.server import ThreadingHTTPServer

import pytest

from defensive_ai_config_auditor.analyzer import AnalysisError, analyze_file, analyze_text
from defensive_ai_config_auditor.dashboard import DashboardHandler, MAX_REQUEST_BYTES


@pytest.fixture
def dashboard():
    server = ThreadingHTTPServer(('127.0.0.1', 0), DashboardHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address
    server.shutdown()
    server.server_close()
    thread.join()


def request(server, path, body=None, headers=None):
    connection = HTTPConnection(*server, timeout=5)
    connection.request('POST' if body is not None else 'GET', path, body, headers or {})
    response = connection.getresponse()
    result = response.status, dict(response.getheaders()), response.read()
    connection.close()
    return result


def test_text_matches_file(tmp_path: Path):
    path = tmp_path / 'compose.yaml'
    text = 'services:\n  app:\n    image: nginx\n    privileged: true\n'
    path.write_text(text, encoding='utf-8')
    assert analyze_file(path, 'docker') == analyze_text(text, 'docker', str(path))
    assert not analyze_text(text, 'docker', selected_rules=['writable-docker-socket'])['findings']


@pytest.mark.parametrize('domain,text,expected', [
    ('docker', 'services:\n  app:\n    image: nginx\n    user: "1000:1000"\n    read_only: true\n', []),
    ('nginx', 'ssl_protocols TLSv1 TLSv1.2;\nautoindex on;', ['legacy-tls-protocols', 'directory-listing-enabled']),
    ('linux', 'PermitRootLogin yes\nPasswordAuthentication yes', ['root-password-ssh-login']),
])
def test_dashboard_analysis(dashboard, domain, text, expected):
    status, headers, body = request(dashboard, '/api/analyze', json.dumps({'text': text, 'domain': domain}), {'Content-Type': 'application/json'})
    assert status == 200
    report = json.loads(body)
    assert [finding['id'] for finding in report['findings']] == expected
    assert report['advisory_only'] is True
    assert headers['Cache-Control'] == 'no-store'


@pytest.mark.parametrize('payload', [[], {}, {'domain': 'docker', 'text': ''}, {'domain': [], 'text': 'x'}, {'domain': 'docker', 'text': 'invalid'}, {'domain': 'docker', 'text': 'services: {}', 'filename': ['x']}, {'domain': 'docker', 'text': 'services: {}', 'path': '/etc/passwd'}, {'domain': 'nginx', 'text': 'x' * 1000001}])
def test_invalid_requests(dashboard, payload):
    status, _, _ = request(dashboard, '/api/analyze', json.dumps(payload), {'Content-Type': 'application/json'})
    assert status == 400


def test_routes_and_headers(dashboard):
    for path in ('/', '/dashboard.css', '/dashboard.js', '/api/health', '/api/rules'):
        status, headers, body = request(dashboard, path)
        assert status == 200 and body
        assert "frame-ancestors 'none'" in headers['Content-Security-Policy']
        assert headers['X-Content-Type-Options'] == 'nosniff'
    assert request(dashboard, '/../analyzer.py')[0] == 404
    assert request(dashboard, '/api/health', '{}', {'Content-Type': 'application/json'})[0] == 404


def test_submission_boundaries(dashboard):
    assert request(dashboard, '/api/analyze', '{}', {'Content-Type': 'text/plain'})[0] == 415
    assert request(dashboard, '/api/analyze', '{}', {'Content-Type': 'application/json', 'Origin': 'https://other.example'})[0] == 403
    assert request(dashboard, '/api/analyze', '{}', {'Content-Type': 'application/json', 'Content-Length': str(MAX_REQUEST_BYTES + 1)})[0] == 413
    assert request(dashboard, '/api/analyze', '{', {'Content-Type': 'application/json'})[0] == 400
    assert request(dashboard, '/api/analyze', '{}', {'Content-Type': 'application/json', 'Content-Length': 'invalid'})[0] == 400


def test_text_size_bound():
    with pytest.raises(AnalysisError, match='exceeds'):
        analyze_text('я' * 500001, 'nginx')
