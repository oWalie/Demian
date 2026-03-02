#!/usr/bin/env python3
"""Scan & archive tool for Windows with OCR and tamper-evident logging.

Features:
- Scan via Windows WIA (PowerShell helper)
- OCR and creation of searchable PDFs via pytesseract
- Archive storage with metadata in SQLite
- Tamper-evident manifest chain with optional HMAC signing
- Verification command for legal defensibility checks
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Optional


APP_DIR = pathlib.Path("archive_store")
MANIFEST = APP_DIR / "manifest.jsonl"
DB_FILE = APP_DIR / "index.db"
FILES_DIR = APP_DIR / "documents"


@dataclass
class ArchiveRecord:
    timestamp_utc: str
    source: str
    archived_path: str
    sha256: str
    ocr_text_path: Optional[str]
    note: Optional[str]


def ensure_dirs() -> None:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    FILES_DIR.mkdir(parents=True, exist_ok=True)


def init_db() -> None:
    ensure_dirs()
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_utc TEXT NOT NULL,
                source TEXT NOT NULL,
                archived_path TEXT NOT NULL,
                sha256 TEXT NOT NULL UNIQUE,
                ocr_text_path TEXT,
                note TEXT
            )
            """
        )
        conn.commit()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def latest_manifest_hash() -> str:
    if not MANIFEST.exists():
        return "0" * 64
    last = None
    with MANIFEST.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                last = json.loads(line)
    if not last:
        return "0" * 64
    return str(last["entry_hash"])


def sign_payload(payload: str) -> Optional[str]:
    key = os.environ.get("SCAN_ARCHIVE_HMAC_KEY")
    if not key:
        return None
    return hmac.new(key.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def append_manifest(record: ArchiveRecord) -> None:
    prev_hash = latest_manifest_hash()
    payload_obj = {
        "timestamp_utc": record.timestamp_utc,
        "source": record.source,
        "archived_path": record.archived_path,
        "sha256": record.sha256,
        "ocr_text_path": record.ocr_text_path,
        "note": record.note,
        "previous_entry_hash": prev_hash,
    }
    payload = json.dumps(payload_obj, ensure_ascii=False, sort_keys=True)
    entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    entry = {
        **payload_obj,
        "entry_hash": entry_hash,
        "entry_hmac": sign_payload(payload),
    }
    with MANIFEST.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def insert_db(record: ArchiveRecord) -> None:
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute(
            """
            INSERT INTO documents(timestamp_utc, source, archived_path, sha256, ocr_text_path, note)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                record.timestamp_utc,
                record.source,
                record.archived_path,
                record.sha256,
                record.ocr_text_path,
                record.note,
            ),
        )
        conn.commit()


def run_ocr_to_pdf(src: pathlib.Path, out_pdf: pathlib.Path, out_txt: pathlib.Path, lang: str) -> None:
    try:
        from PIL import Image
        import pytesseract
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            "OCR dependencies missing. Install with: pip install -r requirements.txt"
        ) from exc

    img = Image.open(src)
    pdf_bytes = pytesseract.image_to_pdf_or_hocr(img, extension="pdf", lang=lang)
    out_pdf.write_bytes(pdf_bytes)
    text = pytesseract.image_to_string(img, lang=lang)
    out_txt.write_text(text, encoding="utf-8")


def windows_wia_scan(target_image: pathlib.Path) -> None:
    script = pathlib.Path(__file__).with_name("wia_scan.ps1")
    if not script.exists():
        raise RuntimeError("wia_scan.ps1 not found")
    cmd = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script),
        "-OutputPath",
        str(target_image),
    ]
    subprocess.run(cmd, check=True)


def archive_input(input_file: pathlib.Path, note: Optional[str], lang: str) -> ArchiveRecord:
    init_db()
    timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    year_month = dt.datetime.now(dt.timezone.utc).strftime("%Y/%m")
    target_dir = FILES_DIR / year_month
    target_dir.mkdir(parents=True, exist_ok=True)

    stem = f"scan_{timestamp}"
    archived_pdf = target_dir / f"{stem}.pdf"
    archived_txt = target_dir / f"{stem}.txt"

    run_ocr_to_pdf(input_file, archived_pdf, archived_txt, lang=lang)

    digest = sha256_file(archived_pdf)
    rel_pdf = archived_pdf.relative_to(APP_DIR).as_posix()
    rel_txt = archived_txt.relative_to(APP_DIR).as_posix()

    record = ArchiveRecord(
        timestamp_utc=timestamp,
        source=input_file.name,
        archived_path=rel_pdf,
        sha256=digest,
        ocr_text_path=rel_txt,
        note=note,
    )
    insert_db(record)
    append_manifest(record)
    return record


def cmd_scan(args: argparse.Namespace) -> int:
    if os.name != "nt":
        print("Scan per WIA funktioniert nur unter Windows. Nutze stattdessen 'import'.", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory() as td:
        tmp_image = pathlib.Path(td) / "scan.jpg"
        windows_wia_scan(tmp_image)
        rec = archive_input(tmp_image, note=args.note, lang=args.lang)

    print(f"Archiviert: {rec.archived_path}")
    print(f"SHA256: {rec.sha256}")
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    src = pathlib.Path(args.file)
    if not src.exists():
        print(f"Datei nicht gefunden: {src}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td) / src.name
        shutil.copy2(src, tmp)
        rec = archive_input(tmp, note=args.note, lang=args.lang)

    print(f"Archiviert: {rec.archived_path}")
    print(f"SHA256: {rec.sha256}")
    return 0


def cmd_verify(_: argparse.Namespace) -> int:
    if not MANIFEST.exists():
        print("Kein Manifest vorhanden.")
        return 0

    ok = True
    prev = "0" * 64
    key = os.environ.get("SCAN_ARCHIVE_HMAC_KEY")

    with MANIFEST.open("r", encoding="utf-8") as f:
        for idx, line in enumerate(f, start=1):
            entry = json.loads(line)
            payload_obj = {
                "timestamp_utc": entry["timestamp_utc"],
                "source": entry["source"],
                "archived_path": entry["archived_path"],
                "sha256": entry["sha256"],
                "ocr_text_path": entry.get("ocr_text_path"),
                "note": entry.get("note"),
                "previous_entry_hash": entry["previous_entry_hash"],
            }
            payload = json.dumps(payload_obj, ensure_ascii=False, sort_keys=True)
            expected_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()

            if entry["previous_entry_hash"] != prev:
                print(f"Fehler in Zeile {idx}: Hash-Kette unterbrochen")
                ok = False
            if entry["entry_hash"] != expected_hash:
                print(f"Fehler in Zeile {idx}: Entry-Hash ungültig")
                ok = False

            if key and entry.get("entry_hmac"):
                expected_hmac = hmac.new(
                    key.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256
                ).hexdigest()
                if expected_hmac != entry.get("entry_hmac"):
                    print(f"Fehler in Zeile {idx}: HMAC ungültig")
                    ok = False

            doc_file = APP_DIR / entry["archived_path"]
            if not doc_file.exists():
                print(f"Fehler in Zeile {idx}: Archivdatei fehlt ({doc_file})")
                ok = False
            else:
                file_hash = sha256_file(doc_file)
                if file_hash != entry["sha256"]:
                    print(f"Fehler in Zeile {idx}: Dateihash passt nicht")
                    ok = False

            prev = entry["entry_hash"]

    if ok:
        print("Verifikation erfolgreich: Kette und Dateihashes sind konsistent.")
        return 0

    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Windows Scan-Archiv mit OCR und Verifikationskette")
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Direkt vom Windows-Scanner einlesen (WIA)")
    scan.add_argument("--note", help="Freie Notiz für das Dokument", default=None)
    scan.add_argument("--lang", help="OCR Sprache, z.B. deu oder eng", default="deu")
    scan.set_defaults(func=cmd_scan)

    imp = sub.add_parser("import", help="Vorhandene Bild/PDF-Datei importieren und OCR anwenden")
    imp.add_argument("file", help="Pfad zur Eingangsdatei")
    imp.add_argument("--note", help="Freie Notiz für das Dokument", default=None)
    imp.add_argument("--lang", help="OCR Sprache, z.B. deu oder eng", default="deu")
    imp.set_defaults(func=cmd_import)

    ver = sub.add_parser("verify", help="Manifest- und Dateiintegrität prüfen")
    ver.set_defaults(func=cmd_verify)

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
