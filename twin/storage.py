"""SQLite storage for snapshots, risk history, events, and cached threat datasets."""

import json
import sqlite3
from pathlib import Path
from typing import Any

from twin.models import AssetRisk, SnapshotDiffEvent, SystemSnapshot


class TwinStorage:
    """Manages SQLite persistence for the digital twin."""

    def __init__(self, db_path: str | Path = "./data/twin.db") -> None:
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
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS risk_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    asset_id TEXT NOT NULL,
                    compromise_probability REAL NOT NULL,
                    criticality REAL NOT NULL,
                    expected_impact REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_risk_asset_ts
                    ON risk_history (asset_id, id);

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    description TEXT NOT NULL,
                    severity TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS connection_features (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    remote_port INTEGER NOT NULL,
                    process_name TEXT NOT NULL,
                    conn_count INTEGER NOT NULL,
                    hour_of_day INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS kev_cache (
                    cve_id TEXT PRIMARY KEY,
                    vendor TEXT,
                    product TEXT,
                    vulnerability_name TEXT,
                    date_added TEXT
                );

                CREATE TABLE IF NOT EXISTS epss_cache (
                    cve_id TEXT PRIMARY KEY,
                    epss REAL NOT NULL,
                    percentile REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS nvd_cache (
                    cve_id TEXT PRIMARY KEY,
                    description TEXT,
                    cvss_score REAL,
                    products_json TEXT
                );

                CREATE TABLE IF NOT EXISTS mitre_techniques (
                    technique_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    tactic TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sync_meta (
                    source TEXT PRIMARY KEY,
                    last_synced TEXT NOT NULL,
                    record_count INTEGER NOT NULL
                );
                """
            )

    def save_snapshot(self, snapshot: SystemSnapshot) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO snapshots (timestamp, payload_json) VALUES (?, ?)",
                (snapshot.timestamp, snapshot.model_dump_json()),
            )
            return int(cur.lastrowid or 0)

    def get_latest_snapshot(self) -> SystemSnapshot | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM snapshots ORDER BY id DESC LIMIT 1"
            ).fetchone()
        if not row:
            return None
        return SystemSnapshot.model_validate_json(row["payload_json"])

    def save_risks(self, timestamp: str, risks: list[AssetRisk]) -> None:
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO risk_history
                    (timestamp, asset_id, compromise_probability, criticality, expected_impact)
                VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (
                        timestamp,
                        r.asset_id,
                        r.compromise_probability,
                        r.criticality,
                        r.expected_impact,
                    )
                    for r in risks
                ],
            )

    def get_asset_risk_series(self, asset_id: str, limit: int = 30) -> list[float]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT expected_impact FROM risk_history
                WHERE asset_id = ?
                ORDER BY id DESC LIMIT ?
                """,
                (asset_id, limit),
            ).fetchall()
        return [float(r["expected_impact"]) for r in reversed(rows)]

    def save_events(self, events: list[SnapshotDiffEvent]) -> None:
        if not events:
            return
        with self._connect() as conn:
            conn.executemany(
                "INSERT INTO events (timestamp, event_type, description, severity) VALUES (?, ?, ?, ?)",
                [(e.timestamp, e.event_type, e.description, e.severity) for e in events],
            )

    def get_recent_events(self, limit: int = 20) -> list[SnapshotDiffEvent]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT timestamp, event_type, description, severity FROM events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            SnapshotDiffEvent(
                timestamp=r["timestamp"],
                event_type=r["event_type"],
                description=r["description"],
                severity=r["severity"],
            )
            for r in reversed(rows)
        ]

    def save_connection_features(self, rows: list[tuple[str, int, str, int, int]]) -> None:
        if not rows:
            return
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO connection_features
                    (timestamp, remote_port, process_name, conn_count, hour_of_day)
                VALUES (?, ?, ?, ?, ?)
                """,
                rows,
            )

    def get_connection_features(self, limit: int = 500) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT timestamp, remote_port, process_name, conn_count, hour_of_day
                FROM connection_features ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def get_sync_status(self) -> dict[str, dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT source, last_synced, record_count FROM sync_meta").fetchall()
        return {
            r["source"]: {"last_synced": r["last_synced"], "record_count": r["record_count"]}
            for r in rows
        }

    def update_sync_meta(self, source: str, timestamp: str, count: int) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sync_meta (source, last_synced, record_count)
                VALUES (?, ?, ?)
                ON CONFLICT(source) DO UPDATE SET
                    last_synced = excluded.last_synced,
                    record_count = excluded.record_count
                """,
                (source, timestamp, count),
            )

    def lookup_vulns_for_product(self, product_keyword: str, limit: int = 5) -> list[dict[str, Any]]:
        """Best-effort offline lookup in NVD + KEV + EPSS caches."""
        kw = f"%{product_keyword.lower()}%"
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT n.cve_id, n.cvss_score, n.description,
                       k.cve_id IS NOT NULL AS is_kev,
                       COALESCE(e.epss, 0.0) AS epss
                FROM nvd_cache n
                LEFT JOIN kev_cache k ON n.cve_id = k.cve_id
                LEFT JOIN epss_cache e ON n.cve_id = e.cve_id
                WHERE LOWER(n.products_json) LIKE ? OR LOWER(n.description) LIKE ?
                ORDER BY is_kev DESC, e.epss DESC, n.cvss_score DESC
                LIMIT ?
                """,
                (kw, kw, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_mitre_techniques(self) -> list[dict[str, str]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT technique_id, name, tactic FROM mitre_techniques").fetchall()
        return [dict(r) for r in rows]

    def upsert_kev(self, rows: list[tuple[str, str, str, str, str]]) -> None:
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO kev_cache
                    (cve_id, vendor, product, vulnerability_name, date_added)
                VALUES (?, ?, ?, ?, ?)
                """,
                rows,
            )

    def upsert_epss(self, rows: list[tuple[str, float, float]]) -> None:
        with self._connect() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO epss_cache (cve_id, epss, percentile) VALUES (?, ?, ?)",
                rows,
            )

    def upsert_nvd(self, rows: list[tuple[str, str, float, str]]) -> None:
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO nvd_cache (cve_id, description, cvss_score, products_json)
                VALUES (?, ?, ?, ?)
                """,
                rows,
            )

    def upsert_mitre(self, rows: list[tuple[str, str, str]]) -> None:
        with self._connect() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO mitre_techniques (technique_id, name, tactic) VALUES (?, ?, ?)",
                rows,
            )
