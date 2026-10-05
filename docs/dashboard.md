# Dashboard guide

[English](dashboard.md) · [Русский](dashboard.ru.md) · [Deutsch](dashboard.de.md)

The local dashboard reviews Docker Compose, Nginx and SSH configuration text using the existing deterministic rules. The interface is in Russian; rule identifiers, evidence and remediation guidance retain the analyzer's English wording. No model is called and no changes are applied.

## Start locally

Python 3.11 or later is required. From the repository root:

```bash
python -m venv .venv
# Windows PowerShell
.venv\Scripts\Activate.ps1
# macOS / Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
da-config-dashboard
```

Open [the dashboard](http://127.0.0.1:8080). Stop it with Ctrl+C. You can also run `python -m defensive_ai_config_auditor.dashboard`. To select another local port, use `da-config-dashboard --port 8081`.

## Start with Docker

```bash
docker compose up --build -d dashboard
docker compose ps dashboard
docker compose stop dashboard
```

Open [the dashboard](http://127.0.0.1:8080). The service runs as a non-root user with a read-only filesystem and publishes port 8080 on the loopback interface only. The health check calls `GET /api/health`. Docker Desktop must be running with its Linux engine accessible.

## Review a configuration

1. Select Docker Compose, Nginx or Linux · SSH. Linux support here is limited to the SSH rules in the catalog.
2. Paste configuration text, choose **Открыть файл** (open file), or load **Пример** (sample). Samples are demonstrative input, not actual system or benchmark results. Opening a file does not automatically select its type or run analysis.
3. Click **Проверить конфигурацию** (analyze). The summary counts findings and enabled rules for the last successful check.
4. Filter by high or medium severity, or search finding identifiers, descriptions, evidence and recommendations. Click a line number to select the source line in the editor. Expand **Рекомендация по исправлению** for remediation guidance.
5. Choose **Экспорт JSON** to download the current report. If you edit the text, type or filename, previous results are marked as stale and export is disabled until a new check succeeds.

Inputs must be UTF-8 and at most 1,000,000 bytes. Empty text, invalid Docker YAML and mismatched request types produce an error; a previous successful result remains visible. The rule catalog lists the full current rule set across all three domains.

## Data and limitations

Submitted text is sent to the dashboard server, processed in memory and not saved or logged by the application. The page uses no third-party fonts, scripts or analytics. It keeps only the current report in page memory; a reload clears it. Downloaded JSON includes filenames, evidence and recommendations and can contain sensitive configuration details.

This is a local development and review service without authentication, TLS or a public deployment configuration. Keep the default loopback binding. The optional `--host` flag is intended for isolated container networking. This service provides single-configuration analysis; directory scans, suppressions, baselines and SARIF export remain available through the CLI. Zero findings do not establish that a configuration is secure. Review and test every proposed change yourself.

## API and verification

- `GET /api/health`: service status and advisory-only flag.
- `GET /api/rules`: complete versioned rule catalog.
- `POST /api/analyze`: JSON with `text`, `domain` (`docker`, `nginx` or `linux`) and optional `filename` (display label, not a server filesystem path).

```bash
python -m pytest
# Reproducible container test service:
docker compose run --rm --build test
```

See [analyzer reference](analyzer.md) and [testing guide](testing.md) for CLI policies and the Python compatibility matrix.
