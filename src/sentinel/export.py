"""Sanitized export helpers for incident bundles and SQLite databases."""

from __future__ import annotations

import getpass
import gzip
import os
import re
import socket
import sqlite3
import zipfile
from pathlib import Path

from sentinel.incidents.bundle import redact_text

_USERS_PATH_RE = re.compile(r"(/Users/)([^/\s\"':;]+)")
_HOME_PATH_RE = re.compile(r"(/home/)([^/\s\"':;]+)")


def sanitize_text(text: str, *, anonymize_host: bool = True) -> str:
    """Redact secrets and optionally anonymize username, home paths, and hostname."""
    if not text:
        return ""
    cleaned = redact_text(text)
    if not anonymize_host:
        return cleaned

    cleaned = _USERS_PATH_RE.sub(r"\1<USER>", cleaned)
    cleaned = _HOME_PATH_RE.sub(r"\1<USER>", cleaned)

    username = ""
    try:
        username = getpass.getuser()
    except Exception:
        username = ""
    if username and len(username) >= 3:
        cleaned = re.sub(rf"\b{re.escape(username)}\b", "<USER>", cleaned)

    hostname = ""
    try:
        hostname = socket.gethostname()
    except OSError:
        hostname = ""
    if hostname and hostname not in {"localhost", "127.0.0.1"} and len(hostname) >= 3:
        cleaned = re.sub(rf"\b{re.escape(hostname)}\b", "<HOST>", cleaned)
        short_host = hostname.split(".")[0]
        if short_host and len(short_host) >= 3 and short_host != hostname:
            cleaned = re.sub(rf"\b{re.escape(short_host)}\b", "<HOST>", cleaned)

    return cleaned


def export_incident_bundle(
    bundle_dir: Path,
    output_zip: Path,
    *,
    sanitize: bool = True,
) -> Path:
    """Export an incident bundle directory into a redacted/sanitized 0600 zip archive."""
    output_zip.parent.mkdir(parents=True, exist_ok=True)
    cleaner = (lambda s: sanitize_text(s, anonymize_host=True)) if sanitize else redact_text

    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(bundle_dir.rglob("*")):
            if not file_path.is_file():
                continue
            rel = file_path.relative_to(bundle_dir)
            if file_path.suffix == ".gz":
                with gzip.open(file_path, "rb") as gz:
                    raw_text = gz.read().decode("utf-8", errors="replace")
                zf.writestr(str(rel.with_suffix("")), cleaner(raw_text))
            else:
                text = file_path.read_text(encoding="utf-8", errors="replace")
                zf.writestr(str(rel), cleaner(text))

    os.chmod(output_zip, 0o600)
    return output_zip


def export_sanitized_db(
    db_path: Path,
    output_db: Path,
    *,
    anonymize_host: bool = True,
) -> Path:
    """Create a safe SQLite backup of sentinel.db, sanitize text columns, and VACUUM."""
    if not db_path.exists():
        raise FileNotFoundError(f"Database not found: {db_path}")

    output_db.parent.mkdir(parents=True, exist_ok=True)
    if output_db.exists():
        output_db.unlink()

    src_uri = db_path.resolve().as_uri() + "?mode=ro"
    src_conn = sqlite3.connect(src_uri, uri=True, timeout=5.0)
    dst_conn = sqlite3.connect(str(output_db), timeout=5.0)
    try:
        src_conn.backup(dst_conn)
    finally:
        src_conn.close()

    try:
        dst_conn.execute("PRAGMA journal_mode=DELETE")
        cleaner = lambda s: sanitize_text(s, anonymize_host=anonymize_host)  # noqa: E731

        _sanitize_table_columns(dst_conn, "events", "id", ["message", "data"], cleaner)
        _sanitize_table_columns(
            dst_conn,
            "incidents",
            "id",
            ["title", "trigger", "resolved_reason", "bundle_path"],
            cleaner,
        )
        _sanitize_table_columns(dst_conn, "actions", "id", ["detail"], cleaner)
        _sanitize_table_columns(dst_conn, "services", "name", ["last_error"], cleaner)
        _sanitize_table_columns(dst_conn, "collector_status", "name", ["last_error"], cleaner)

        dst_conn.commit()
        dst_conn.execute("VACUUM")
        dst_conn.commit()
    finally:
        dst_conn.close()

    os.chmod(output_db, 0o600)
    return output_db


def _sanitize_table_columns(
    conn: sqlite3.Connection,
    table: str,
    pk_col: str,
    cols: list[str],
    cleaner: object,
) -> None:
    """Sanitize specified text columns in-place if the table exists."""
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table,),
    ).fetchone()
    if exists is None:
        return

    assert callable(cleaner)
    select_cols = ", ".join([pk_col, *cols])
    rows = conn.execute(f"SELECT {select_cols} FROM {table}").fetchall()  # noqa: S608
    if not rows:
        return

    assignments = ", ".join(f"{col} = ?" for col in cols)
    sql = f"UPDATE {table} SET {assignments} WHERE {pk_col} = ?"  # noqa: S608
    updates: list[tuple[object, ...]] = []
    for row in rows:
        pk_val = row[0]
        new_vals: list[object] = []
        changed = False
        for val in row[1:]:
            if isinstance(val, str) and val:
                cleaned = cleaner(val)
                if cleaned != val:
                    changed = True
                new_vals.append(cleaned)
            else:
                new_vals.append(val)
        if changed:
            updates.append((*new_vals, pk_val))

    if updates:
        conn.executemany(sql, updates)
