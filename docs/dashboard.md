# Dashboard guide

**Language / Язык / Sprache:** **English** · [Русский](dashboard.ru.md) · [Deutsch](dashboard.de.md)

[← Project instructions](../README.md)

## Start

Install the project as described in the README. Choose one command below. Open [the local dashboard](http://127.0.0.1:8080). Use Ctrl+C to stop the Python process. Docker binds to loopback. Keep the service local because it has no authentication.

```bash
da-config-dashboard
da-config-dashboard --history audits.sqlite3 --ollama-model llama3.2:latest --ollama-model qwen3:8b
docker compose up --build -d dashboard
```

Run Python and Ollama on the same host with preinstalled local models. The default container and Python launcher use rules only, without persistence.

## Workflow

1. Select the language and theme in the header. Select one of nine formats. Use YAML with `mode: "0640"` for Linux file permissions, sshd_config for SSH or a [Service] section for systemd. Paste, open an example or drop 1–20 distinct UTF-8 files of one format. Each file must be nonempty, free of NULs and at most 1,000,000 bytes. The entire JSON request is limited to 6,004,096 bytes.
2. Toggle rules and adjust session severity in the catalog. A dot marks the default. Enable all resets overrides. Run with Ctrl+Enter or ⌘+Enter. Search, filter or sort the results. Click a line to highlight it. Recheck after editing before export or navigation. Reports from storage have no editor links.
3. Export the entire report as JSON, SARIF or portable HTML. PDF opens the browser print dialog. Select Save as PDF. Reports may contain sensitive file and service names.
4. Start with `--history` and check Save report before a run. A project appears after the first save. SQLite stores reports without input text. Protect the file and remove individual records from History. Overview shows the last 20 saved runs and the severity distribution for the current report.
5. Compare two reports from one project with the same files, rules and severity settings. The earlier run must be complete. Failed files remain unknown. Text diff accepts two versions up to 100,000 characters each and 10,000 line breaks combined. No diff is persisted.

## AI lab

Rules-only mode does not contact a model. Assistant mode includes matched rules. Comparison sends the same projected settings independently without rule results. Review the exact message preview before confirming. Only recognized keys, value categories, presence information and policy conditions are included. Configuration structure can still be sensitive. Confidence is self-reported. See [model setup](models.md) for cloud opt-in and costs.

Local templates suggest changes to supported lines. Review the diff and confirm before replacing text in the editor. Re-run checks and test in isolation. Disk files are unchanged. Reloading clears in-page data.

Compare rule performance with up to five predictions.json files matching the selected split. Download the comparison as JSON. Missing measurements appear as dashes. See [methodology](methodology.md).
