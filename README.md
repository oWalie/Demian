# Demian – Scan & Archiv Tool (Windows, OCR, revisionssicher)

Dieses Projekt stellt ein **Windows-Scan-Tool** bereit, mit dem Dokumente gescannt, per OCR durchsuchbar gemacht und in einem manipulationssensitiven Archiv abgelegt werden.

## Features

- **Direktes Scannen auf Windows** via WIA (`scan`-Befehl, PowerShell/COM)
- **OCR** (Tesseract) und Erzeugung von durchsuchbaren PDFs
- **Archivierung** in klarer Ordnerstruktur (`archive_store/documents/YYYY/MM`)
- **Hashing (SHA-256)** pro archivierter PDF
- **Manipulationsnachweis** über JSONL-Manifest mit Hash-Kette
- **Optionale Signatur** jedes Manifest-Eintrags via HMAC (`SCAN_ARCHIVE_HMAC_KEY`)
- **Verifikation** der gesamten Kette inkl. Dateihashes (`verify`)

> Hinweis: Für echte „Rechtssicherheit“ im regulatorischen Sinne (z. B. GoBD/ISO 14641, qualifizierte Zeitstempel, Rollen-/Rechtekonzepte, Löschkonzepte) sind organisatorische Maßnahmen und ggf. zertifizierte Komponenten zusätzlich erforderlich.

## Voraussetzungen

1. **Windows** (für Direktscan über WIA)
2. **Python 3.10+**
3. **Tesseract OCR** installiert und im PATH
4. Python-Dependencies:

```bash
pip install -r requirements.txt
```

## Nutzung

### 1) Direkt vom Scanner scannen (nur Windows/WIA)

```bash
python scanner_tool.py scan --note "Eingangsrechnung 2026-03" --lang deu
```

### 2) Vorhandene Datei importieren (z. B. JPG, PNG)

```bash
python scanner_tool.py import ./beleg.jpg --note "Nachscan" --lang deu
```

### 3) Archivintegrität prüfen

```bash
python scanner_tool.py verify
```

## HMAC für stärkeren Manipulationsnachweis

Wenn gesetzt, wird jeder Manifest-Eintrag zusätzlich HMAC-signiert.

```bash
set SCAN_ARCHIVE_HMAC_KEY=SehrLangerGeheimerSchluessel
python scanner_tool.py import ./beleg.jpg
python scanner_tool.py verify
```

## Archivstruktur

- `archive_store/index.db` – Metadatenindex (SQLite)
- `archive_store/manifest.jsonl` – Hash-Kette pro Archivierungsvorgang
- `archive_store/documents/YYYY/MM/*.pdf` – archivierte, OCR-durchsuchbare PDFs
- `archive_store/documents/YYYY/MM/*.txt` – extrahierter OCR-Text

## Empfehlungen für produktiven Einsatz

- Zugriffsschutz (NTFS ACLs), Verschlüsselung (BitLocker), regelmäßige Backups
- Optionales Write-Once-Storage / WORM-Ziele
- Externe Zeitstempeldienste (RFC 3161) integrieren
- Rollen- und Freigabekonzept für revisionssichere Prozesse
