# Defensive AI Configuration Auditor

**Choose your language / Выберите язык / Sprache wählen**

| English | Русский | Deutsch |
| --- | --- | --- |
| **Project instructions · current language** | [Инструкция по проекту →](README.ru.md) | [Projektanleitung →](README.de.md) |
| [Dashboard guide →](docs/dashboard.md) | [Руководство по панели →](docs/dashboard.ru.md) | [Dashboard-Anleitung →](docs/dashboard.de.md) |

**1.0 · Local advisory auditor and reproducible evaluation suite.** 72 checks cover Docker Compose, Nginx, OpenSSH, systemd, Linux permission metadata, Kubernetes, Dockerfile, PostgreSQL and Redis. Review one file or a bounded batch. Model assistance and SQLite storage are opt-in.

## Research questions

- What precision, recall, and false-positive rate does a reviewer achieve?
- Are proposed remediations valid, minimal, and functionality-preserving?
- How often should a system abstain or escalate to a human?
- Are results stable across equivalent configuration formats?

## Quick start

Requires Python 3.11+.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
da-config-audit validate benchmark
da-config-audit benchmark --split development
da-config-audit evaluate examples/predictions.json benchmark
pytest
```

### Docker

For a reproducible test run without installing Python locally:

```bash
docker compose run --rm --build test
```

The Docker setup pins a Python 3.11 baseline and provides a compatibility matrix for Python 3.12, 3.13, and 3.14. See [reproducible testing](docs/testing.md) for the exact versions and commands.

## Management dashboard

The local dashboard supports Russian, English and German, light and dark themes, projects, history, comparisons, severity overrides, a model lab and JSON, SARIF, HTML and print-to-PDF export. Review proposed edits before accepting them in the editor. Disk files stay unchanged.

```bash
da-config-dashboard
# Or start the local Docker service:
docker compose up --build -d dashboard
```

Open the [local dashboard](http://127.0.0.1:8080). Follow the [dashboard guide](docs/dashboard.md) to enable local history or specific models. The dashboard has no user authentication. Keep the port local.

## Analyze a configuration

Run transparent, deterministic checks on a local Docker Compose, Nginx, or SSH configuration:

```bash
da-config-audit rules
da-config-audit analyze compose.yaml --domain docker
da-config-audit analyze nginx.conf --domain nginx
da-config-audit analyze sshd_config --domain linux
da-config-audit scan services --domain docker --pattern "**/compose*.yaml"
da-config-audit scan services --domain docker --pattern "**/compose*.yaml" --rule privileged-container
da-config-audit analyze compose.yaml --domain docker --format sarif --fail-on high
da-config-audit scan nginx --domain nginx --pattern "**/*.conf" --suppressions suppressions.json
da-config-audit scan services --domain docker --pattern "**/compose*.yaml" --baseline previous.json --fail-on high
```

The analyzer emits advisory JSON, HTML, text or SARIF 2.1.0, never modifies the input, and does not call a model or access the network. Directory scans require an explicit domain and relative glob, are bounded, and report per-file failures without guessing file types. Findings return success by default; CI can opt into a distinct policy exit code with `--fail-on`. Reviewed exceptions can be supplied as exact, reasoned, time-limited suppressions; findings remain visible and expired exceptions do not disable policy. A previous JSON report can serve as a bounded baseline so policy gates only new findings while still reporting unchanged and resolved items. Its deliberately small rule set catches explicit high-confidence conditions; it is not a complete security scanner. See [analyzer documentation](docs/analyzer.md).

`da-config-audit rules` emits the complete versioned rule catalog as JSON, including stable IDs, domains, severities, descriptions, and remediation guidance.

Repeat `--rule ID` to run an explicit allowlist. Unknown, duplicate, or cross-domain IDs are rejected, and reports record the exact enabled set so baseline comparisons cannot silently mix different scopes.

The sample predictions are intentionally incomplete and exist only to demonstrate the file format. Their output is not a benchmark result.

Prediction files are validated against `schemas/predictions.schema.json` before scoring. Duplicate case IDs, unknown benchmark IDs, duplicate finding IDs, and unexpected fields are rejected so malformed experiment output cannot silently alter reported metrics.

## Benchmark layout

The 174 synthetic cases include 144 paired regression examples, 12 original scenarios and a separate 18-case holdout. The default development split excludes the holdout. Results report per-format F1, coverage, errors and abstentions. Measure model performance separately from rule regression tests.

```bash
da-config-audit benchmark --split holdout
da-config-audit benchmark --predictions examples/predictions.json
da-config-audit benchmark --split regression --limit 2 --ollama-model llama3.2:latest
```

Each YAML case contains a configuration excerpt, expected defensive findings, acceptable remediation properties, and a human-review note. Cases with an empty `expected_findings` list are controls used to measure false positives.

The evaluator scores finding identifiers:

- **precision** = TP / (TP + FP)
- **recall** = TP / (TP + FN)
- **false-positive rate** = control cases with any predicted finding / reviewed control cases
- **remediation validity** = valid submitted remediations / submitted remediations

Remediation validity is supplied by a human or isolated test harness in the prediction file; the evaluator never assumes prose is safe merely because a model produced it. If no remediation was assessed, the value is reported as `null`.

## Scope and limitations

This corpus is deliberately small (174 cases) and is suitable for pipeline development, not general claims. Expected findings are curated labels, not universal security truth. Context can change risk. No configuration is modified automatically. See [methodology](docs/methodology.md), [threat model](docs/threat-model.md), and [safety](docs/safety.md).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Licensed under the MIT License.

For terminal review, add `--format text` to `analyze` or `scan`. JSON reports also
include severity totals and policy-eligible counts after exceptions and baseline
comparison; see [report formats](docs/analyzer.md#terminal-output).
