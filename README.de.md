# Defensive AI Configuration Auditor

**Choose your language / Выберите язык / Sprache wählen**

| English | Русский | Deutsch |
| --- | --- | --- |
| [Project instructions →](README.md) | [Инструкция по проекту →](README.ru.md) | **Projektanleitung · aktuelle Sprache** |
| [Dashboard guide →](docs/dashboard.md) | [Руководство по панели →](docs/dashboard.ru.md) | [Dashboard-Anleitung →](docs/dashboard.de.md) |

**1.0 · Lokale Konfigurationsprüfung und reproduzierbare Auswertung.** 72 Regeln für Docker Compose, Nginx, OpenSSH, systemd, Linux-Dateirechte, Kubernetes, Dockerfile, PostgreSQL und Redis. Einzelne Dateien oder Gruppen prüfen. KI und SQLite sind optional.

## Forschungsfragen

- Welche Präzision, Trefferquote und Falsch-Positiv-Rate erreicht ein Prüfer?
- Sind Korrekturen gültig, minimal und funktionserhaltend?
- Wann sollte das System auf ein Urteil verzichten oder einen Menschen hinzuziehen?
- Bleiben Ergebnisse bei gleichwertigen Konfigurationsformaten stabil?

## Schnellstart

Python 3.11 oder neuer ist erforderlich.

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
da-config-audit validate benchmark
da-config-audit benchmark --split development
da-config-audit evaluate examples/predictions.json benchmark
python -m pytest
```

Reproduzierbare Tests mit Docker ohne lokale Python-Installation:

```bash
docker compose run --rm --build test
```

Docker verwendet Python 3.11 als Basis und bietet eine Kompatibilitätsmatrix für Python 3.12–3.14. Genaue Versionen und Befehle finden Sie in der [Testanleitung](docs/testing.md).

## Verwaltungsdashboard

Das lokale Dashboard bietet Russisch, Englisch und Deutsch, helles und dunkles Design, Projekte, Verlauf, Vergleiche, Schweregrade, ein KI-Labor und Export als JSON, SARIF, HTML und PDF über den Druckdialog. Änderungen nach Prüfung im Editor übernehmen. Dateien bleiben unverändert.

```bash
da-config-dashboard
# Oder mit Docker starten:
docker compose up --build -d dashboard
```

Das [lokale Dashboard](http://127.0.0.1:8080) öffnen. [Anleitung](docs/dashboard.de.md) zur lokalen Speicherung und Modellauswahl lesen. Ohne Benutzeranmeldung nur lokal verwenden.

## Konfiguration über die CLI analysieren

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
da-config-audit analyze compose.yaml --domain docker --format text
```

Der Analysator gibt beratende Berichte als JSON, SARIF 2.1.0, HTML oder Text aus. Er verändert keine Eingaben, ruft kein Modell auf und greift nicht auf das Netzwerk zu. Verzeichnisscans erfordern einen expliziten Konfigurationstyp und ein relatives Glob-Muster. Scans sind begrenzt und melden Fehler pro Datei, ohne Dateitypen zu erraten.

Befunde führen standardmäßig nicht zu einem Fehlercode. CI kann mit `--fail-on` einen eigenen Richtlinien-Exitcode aktivieren. Geprüfte Ausnahmen benötigen eine genaue Zuordnung, eine Begründung und ein Ablaufdatum; Befunde bleiben sichtbar und abgelaufene Ausnahmen deaktivieren die Richtlinie nicht. Ein vorheriger JSON-Bericht kann als Baseline dienen: Die Richtlinie bewertet dann nur neue Befunde, während unveränderte und behobene Befunde ebenfalls gemeldet werden.

`da-config-audit rules` gibt den vollständigen versionierten Katalog mit stabilen Kennungen, Konfigurationstypen, Schweregraden, Beschreibungen und Empfehlungen aus. Wiederholen Sie `--rule ID` für eine explizite Regelauswahl. Unbekannte, doppelte und typfremde Kennungen werden abgelehnt. Berichte halten die genaue Regelauswahl fest, damit Baseline-Vergleiche keine unterschiedlichen Prüfbereiche vermischen. JSON-Berichte enthalten Schweregrad-Summen und die nach Ausnahmen und Baseline richtlinienrelevanten Befunde. Details: [Analysator](docs/analyzer.md).

Die Beispieldatei predictions ist absichtlich unvollständig und demonstriert nur das Format, kein Benchmark-Ergebnis. Vor der Bewertung erfolgt eine Prüfung anhand von `schemas/predictions.schema.json`; doppelte oder unbekannte Kennungen und unerwartete Felder werden abgelehnt.

## Benchmark und Kennzahlen

174 synthetische Fälle umfassen 144 paarweise Regressionstests, 12 ursprüngliche Szenarien und eine getrennte Gruppe von 18 Fällen. Die Entwicklungsmenge schließt diese Gruppe aus. Der Bericht enthält F1, Abdeckung, Fehler und Enthaltungen pro Format. Modelle getrennt von Regeln beurteilen.

```bash
da-config-audit benchmark --split holdout
da-config-audit benchmark --predictions examples/predictions.json
da-config-audit benchmark --split regression --limit 2 --ollama-model llama3.2:latest
```

Jeder YAML-Fall enthält einen Konfigurationsausschnitt, erwartete Befunde, zulässige Eigenschaften von Korrekturen und einen Hinweis für die manuelle Prüfung. Fälle mit leerem `expected_findings` dienen als Kontrollen für falsch-positive Ergebnisse.

- **Präzision (precision)** = TP / (TP + FP).
- **Trefferquote (recall)** = TP / (TP + FN).
- **Falsch-Positiv-Rate** = Kontrollfälle mit mindestens einem vorhergesagten Befund / beantwortete Kontrollfälle.
- **Gültigkeit der Korrekturen** = gültige eingereichte Korrekturen / alle eingereichten Korrekturen.

Die Gültigkeit wird von einem Menschen oder einem isolierten Testsystem in der predictions-Datei angegeben. Der Evaluator nimmt nicht an, dass ein Text sicher ist, nur weil ein Modell ihn erzeugt hat. Wurde keine Korrektur bewertet, ist der Wert `null`.

## Umfang und Grenzen

Die 174 Fälle eignen sich für die Entwicklung der Bewertungspipeline, nicht für allgemeine Aussagen. Erwartete Befunde sind kuratierte Kennzeichnungen und keine universelle Sicherheitswahrheit; der Kontext beeinflusst das Risiko. Der kleine Regelsatz erkennt explizite Bedingungen und ist kein vollständiger Sicherheitsscanner. Änderungen erfolgen nicht automatisch. Siehe [Methodik](docs/methodology.md), [Bedrohungsmodell](docs/threat-model.md) und [Sicherheitshinweise](docs/safety.md).

## Mitwirken und Sicherheitsmeldungen

Siehe [CONTRIBUTING.md](CONTRIBUTING.md) und [SECURITY.md](SECURITY.md). MIT-Lizenz. Die detaillierten technischen Referenzen zu CLI und Methodik sind derzeit auf Englisch verfügbar; README und Dashboard-Anleitung liegen in drei Sprachen vor.
