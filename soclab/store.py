"""Private local storage for normalized findings."""
from contextlib import closing
import json
import os
import sqlite3
from pathlib import Path


def _path(path, create=False):
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Finding store must not be a symlink")
    if create:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
    if not path.is_file():
        raise FileNotFoundError(path)
    if path.stat().st_mode & 0o077:
        raise PermissionError("Finding store must be accessible only to its owner")
    return path.resolve()


def save_findings(path, findings):
    path = _path(path, create=True)
    inserted = 0
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS findings (
            index_name TEXT NOT NULL, finding_id TEXT NOT NULL,
            timestamp TEXT NOT NULL, body TEXT NOT NULL,
            PRIMARY KEY (index_name, finding_id))""")
        for finding in findings:
            if not finding.get("id"):
                raise ValueError("Finding ID is required for storage")
            cursor = db.execute(
                "INSERT OR IGNORE INTO findings VALUES (?, ?, ?, ?)",
                (finding.get("index", ""), finding["id"], finding.get("timestamp", ""),
                 json.dumps(finding, ensure_ascii=False)))
            inserted += cursor.rowcount
    return inserted


def load_findings(path, limit=1000):
    path = _path(path)
    uri = path.as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        rows = db.execute("SELECT body FROM findings ORDER BY timestamp DESC LIMIT ?",
                          (max(1, min(int(limit), 100000)),)).fetchall()
    return [json.loads(row[0]) for row in rows]
