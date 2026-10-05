# Dashboard-Anleitung

[English](dashboard.md) · [Русский](dashboard.ru.md) · [Deutsch](dashboard.de.md)

Das lokale Dashboard prüft Konfigurationstexte für Docker Compose, Nginx und SSH mit den vorhandenen deterministischen Regeln. Die Oberfläche ist auf Russisch; Regelkennungen, Befunde und Empfehlungen behalten den englischen Text des Analysators bei. Es wird kein Modell aufgerufen und es werden keine Änderungen angewendet.

## Lokal starten

Python 3.11 oder neuer ist erforderlich. Im Stammverzeichnis des Repositorys:

```bash
python -m venv .venv
# Windows PowerShell
.venv\Scripts\Activate.ps1
# macOS / Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
da-config-dashboard
```

Öffnen Sie [das Dashboard](http://127.0.0.1:8080). Beenden Sie den Server mit Strg+C. Alternativ: `python -m defensive_ai_config_auditor.dashboard`. Für einen anderen lokalen Port: `da-config-dashboard --port 8081`.

## Mit Docker starten

```bash
docker compose up --build -d dashboard
docker compose ps dashboard
docker compose stop dashboard
```

Öffnen Sie [das Dashboard](http://127.0.0.1:8080). Der Dienst läuft ohne Root-Rechte mit einem schreibgeschützten Dateisystem. Port 8080 wird nur an der Loopback-Adresse veröffentlicht. Die Zustandsprüfung ruft `GET /api/health` auf. Docker Desktop muss laufen und seine Linux-Engine muss erreichbar sein.

## Konfiguration prüfen

1. Wählen Sie Docker Compose, Nginx oder Linux · SSH. Die Linux-Prüfung ist auf die SSH-Regeln im Katalog begrenzt.
2. Fügen Sie Text ein, wählen Sie **Открыть файл** (Datei öffnen) oder **Пример** (Beispiel). Beispiele dienen zur Demonstration und sind keine Ergebnisse eines realen Systems oder Benchmarks. Beim Öffnen einer Datei werden weder der Typ ausgewählt noch die Analyse automatisch gestartet.
3. Klicken Sie auf **Проверить конфигурацию** (Konfiguration prüfen). Die Übersicht zeigt Befunde und aktivierte Regeln der letzten erfolgreichen Prüfung.
4. Filtern Sie nach hohem oder mittlerem Risiko oder suchen Sie nach Kennungen, Beschreibungen, Befunden und Empfehlungen. Ein Klick auf die Zeilennummer markiert die Quellzeile im Editor. Öffnen Sie **Рекомендация по исправлению**, um die Empfehlung anzuzeigen.
5. Mit **Экспорт JSON** laden Sie den aktuellen Bericht herunter. Wenn Text, Typ oder Dateiname geändert werden, wird das vorherige Ergebnis als veraltet markiert. Der Export bleibt bis zur nächsten erfolgreichen Prüfung deaktiviert.

Eingaben müssen UTF-8-kodiert und höchstens 1.000.000 Bytes groß sein. Leerer Text, ungültiges Docker-YAML und falsche Anfragetypen führen zu einer Fehlermeldung; ein vorheriges erfolgreiches Ergebnis bleibt sichtbar. Der Katalog zeigt alle aktuellen Regeln für die drei Konfigurationstypen.

## Daten und Grenzen

Der Text wird an den Dashboard-Server gesendet, im Speicher verarbeitet und von der Anwendung weder gespeichert noch protokolliert. Die Seite verwendet keine externen Schriftarten, Skripte oder Analysedienste. Nur der aktuelle Bericht bleibt im Seitenspeicher; beim Neuladen wird er gelöscht. Heruntergeladenes JSON enthält Dateinamen, Befunde und Empfehlungen und kann sensible Konfigurationsdetails enthalten.

Dies ist ein lokaler Dienst für Entwicklung und Prüfung ohne Authentifizierung, TLS oder Konfiguration für eine öffentliche Bereitstellung. Behalten Sie die Loopback-Bindung bei. Der optionale Parameter `--host` ist für isolierte Containernetzwerke vorgesehen. Das Dashboard analysiert eine einzelne Konfiguration; Verzeichnisscans, Ausnahmen, Baseline-Vergleiche und SARIF-Export sind über die CLI verfügbar. Keine Befunde sind kein Sicherheitsnachweis. Prüfen und testen Sie jede vorgeschlagene Änderung selbst.

## API und Tests

- `GET /api/health`: Dienststatus und Kennzeichnung als beratende Analyse.
- `GET /api/rules`: vollständiger, versionierter Regelkatalog.
- `POST /api/analyze`: JSON mit `text`, `domain` (`docker`, `nginx` oder `linux`) und optional `filename` (Anzeigename, kein Dateipfad auf dem Server).

```bash
python -m pytest
# Reproduzierbare Tests im Container:
docker compose run --rm --build test
```

Weitere Informationen zu CLI-Richtlinien und Python-Versionen: [Analysator](analyzer.md), [Tests](testing.md).
