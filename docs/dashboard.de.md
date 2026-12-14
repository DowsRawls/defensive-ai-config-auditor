# Dashboard-Anleitung

**Language / Язык / Sprache:** [English](dashboard.md) · [Русский](dashboard.ru.md) · **Deutsch**

[← Projektanleitung](../README.de.md)

## Start

Projekt gemäß README installieren und einen der folgenden Befehle wählen. [Lokales Dashboard](http://127.0.0.1:8080) öffnen. Strg+C beendet den Python-Prozess. Docker bindet an Loopback. Wegen fehlender Anmeldung nur lokal verwenden.

```bash
da-config-dashboard
da-config-dashboard --history audits.sqlite3 --ollama-model llama3.2:latest --ollama-model qwen3:8b
docker compose up --build -d dashboard
```

Python und Ollama auf demselben Rechner mit bereits installierten lokalen Modellen starten. Standardmäßig sind Modelle und Speicherung deaktiviert.

## Ablauf

1. Sprache und Design in der Kopfzeile einstellen. Eines der neun Formate wählen. Für Linux-Dateirechte YAML mit `mode: "0640"` verwenden, für SSH sshd_config und für systemd [Service]. Text einfügen, Beispiel laden oder 1–20 verschieden benannte Dateien eines Formats ablegen. UTF-8, ohne Nullbytes, pro Datei höchstens 1 000 000 Bytes, für die JSON-Anfrage insgesamt höchstens 6 004 096 Bytes.
2. Regeln und Schweregrade für diese Sitzung im Katalog auswählen. Der Punkt zeigt die Vorgabe. Alle aktivieren setzt auch die Schweregrade zurück. Mit Strg+Enter oder ⌘+Enter prüfen. Ergebnisse durchsuchen, filtern oder sortieren. Zeilennummern führen zum aktuellen Text. Nach Änderungen vor Navigation und Export erneut prüfen.
3. Vollständigen Bericht als JSON, SARIF oder HTML speichern. Für PDF im Druckdialog Als PDF speichern wählen. Berichte können vertrauliche Datei- und Dienstnamen enthalten.
4. Mit `--history` starten und vor der Prüfung Bericht speichern auswählen. Projekte erscheinen nach dem ersten Speichern. SQLite speichert Berichte ohne Konfigurationstext. Datenbank schützen und bei Bedarf einzelne Einträge löschen. Die Übersicht zeigt die letzten 20 Prüfungen und die Risikoverteilung des aktuellen Berichts.
5. Zwei Berichte desselben Projekts mit identischen Dateien, Regeln und Schweregraden vergleichen. Die erste Prüfung muss vollständig sein. Fehlerhafte Dateien bleiben ungeklärt. Der Textvergleich verarbeitet bis zu 100 000 Zeichen je Version und 10 000 Zeilenumbrüche insgesamt. Der Vergleich wird nicht gespeichert.

## KI-Labor

Der Regelmodus läuft lokal. Im Assistenzmodus erhält das Modell die Regelbefunde. Beim Vergleich erhalten Modelle unabhängig dieselben reduzierten Angaben ohne Regelbefunde. Vor Versand Vorschau prüfen und bestätigen. Nur bekannte Felder, Kategorien, Angaben zur Präsenz und Regelbedingungen werden übermittelt. Auch Strukturen können vertraulich sein. Konfidenz ist eine Selbsteinschätzung. [Modelle und Kosten](models.md).

Lokale Vorlagen schlagen Änderungen für unterstützte Zeilen vor. Diff prüfen, Übernahme im Editor bestätigen und erneut testen. Dateien bleiben unverändert. Neuladen leert den Text.

Bis zu fünf passende predictions.json-Dateien mit dem gewählten Testsatz vergleichen und Ergebnisse als JSON speichern. Striche markieren fehlende Messwerte. [Methodik](methodology.md).
