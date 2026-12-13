"""SQLite storage for known-bad hashes, trusted hashes, and scan cache."""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class SandboxStorage:
    """Manages SQLite persistence for the Download Sandbox."""

    def __init__(self, db_path: str | Path = "./data/sandbox.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS bad_hashes (
                    sha256 TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    added_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS trusted_hashes (
                    sha256 TEXT PRIMARY KEY,
                    note TEXT,
                    added_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scan_cache (
                    file_path TEXT PRIMARY KEY,
                    mtime REAL NOT NULL,
                    size INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    scanned_at TEXT NOT NULL
                );
                """
            )

    def upsert_bad_hashes(self, rows: list[tuple[str, str, str, str]]) -> None:
        with self._connect() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO bad_hashes (sha256, source, reason, added_at) VALUES (?, ?, ?, ?)",
                rows,
            )

    def add_bad_hash(self, sha256: str, source: str, reason: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self.upsert_bad_hashes([(sha256.lower(), source, reason, now)])

    def is_bad_hash(self, sha256: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT sha256, source, reason FROM bad_hashes WHERE sha256 = ?",
                (sha256.lower(),),
            ).fetchone()
        return dict(row) if row else None

    def add_trusted_hash(self, sha256: str, note: str = "User allowed") -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO trusted_hashes (sha256, note, added_at) VALUES (?, ?, ?)",
                (sha256.lower(), note, now),
            )

    def is_trusted_hash(self, sha256: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM trusted_hashes WHERE sha256 = ?",
                (sha256.lower(),),
            ).fetchone()
        return row is not None

    def get_cached_scan(self, file_path: str, mtime: float, size: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT sha256, verdict, reason FROM scan_cache
                WHERE file_path = ? AND mtime = ? AND size = ?
                """,
                (file_path, mtime, size),
            ).fetchone()
        return dict(row) if row else None

    def save_scan_cache(
        self, file_path: str, mtime: float, size: int, sha256: str, verdict: str, reason: str
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scan_cache
                    (file_path, mtime, size, sha256, verdict, reason, scanned_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (file_path, mtime, size, sha256, verdict, reason, now),
            )

    def count_bad_hashes(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM bad_hashes").fetchone()
        return int(row["c"]) if row else 0
