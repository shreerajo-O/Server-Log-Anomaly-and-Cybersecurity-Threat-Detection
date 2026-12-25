"""SQLite relational storage for scan runs and prioritized incidents (Lab 11)."""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Sequence

from sentinellog.exceptions import DatabaseConnectionError

DEFAULT_SQL_DB = Path("sentinellog.db")


class SQLiteIncidentStore:
    """Thread-safe SQLite store managing ``scan_runs`` and ``incidents`` tables."""

    def __init__(self, db_path: Path | str = DEFAULT_SQL_DB) -> None:
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        try:
            if self.db_path != ":memory:":
                Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._init_schema()
        except (sqlite3.Error, OSError) as exc:
            raise DatabaseConnectionError(f"Failed to open SQLite database '{self.db_path}': {exc}") from exc

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    mode TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    files_scanned INTEGER NOT NULL DEFAULT 0,
                    valid_lines INTEGER NOT NULL DEFAULT 0,
                    malformed_lines INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id INTEGER,
                    ip_address TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    base_severity TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    z_score REAL NOT NULL DEFAULT 0.0,
                    priority TEXT NOT NULL,
                    priority_score REAL NOT NULL,
                    relative_percentile REAL NOT NULL DEFAULT 0.0,
                    detected_at TEXT NOT NULL,
                    source_file TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY (run_id) REFERENCES scan_runs(id)
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_sev ON incidents(severity);
                CREATE INDEX IF NOT EXISTS idx_incidents_prio ON incidents(priority_score DESC);
                CREATE INDEX IF NOT EXISTS idx_incidents_ip ON incidents(ip_address);
                """
            )
            self._conn.commit()

    def create_run(
        self,
        mode: str,
        files_scanned: int = 0,
        valid_lines: int = 0,
        malformed_lines: int = 0,
        started_at: Optional[str] = None,
    ) -> int:
        ts = started_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        try:
            with self._lock:
                cur = self._conn.execute(
                    """
                    INSERT INTO scan_runs (mode, started_at, files_scanned, valid_lines, malformed_lines)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (mode, ts, int(files_scanned), int(valid_lines), int(malformed_lines)),
                )
                self._conn.commit()
                return int(cur.lastrowid)
        except sqlite3.Error as exc:
            raise DatabaseConnectionError(f"Failed to create scan run: {exc}") from exc

    def update_run_stats(
        self,
        run_id: int,
        files_scanned: int,
        valid_lines: int,
        malformed_lines: int,
    ) -> None:
        try:
            with self._lock:
                self._conn.execute(
                    """
                    UPDATE scan_runs
                    SET files_scanned = ?, valid_lines = ?, malformed_lines = ?
                    WHERE id = ?
                    """,
                    (int(files_scanned), int(valid_lines), int(malformed_lines), int(run_id)),
                )
                self._conn.commit()
        except sqlite3.Error as exc:
            raise DatabaseConnectionError(f"Failed to update scan run {run_id}: {exc}") from exc

    def insert_incidents(
        self,
        incidents: Sequence[dict],
        run_id: Optional[int] = None,
        source_file: str = "",
    ) -> int:
        if not incidents:
            return 0
        rows = [
            (
                run_id,
                str(inc["ip_address"]),
                str(inc["attack_type"]),
                str(inc.get("base_severity", inc["severity"])),
                str(inc["severity"]),
                float(inc["risk_score"]),
                float(inc.get("z_score", 0.0)),
                str(inc.get("priority", "P4")),
                float(inc.get("priority_score", inc["risk_score"])),
                float(inc.get("relative_percentile", 0.0)),
                str(inc["detected_at"]),
                str(inc.get("source_file", source_file)),
            )
            for inc in incidents
        ]
        try:
            with self._lock:
                self._conn.executemany(
                    """
                    INSERT INTO incidents (
                        run_id, ip_address, attack_type, base_severity, severity,
                        risk_score, z_score, priority, priority_score,
                        relative_percentile, detected_at, source_file
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
                self._conn.commit()
                return len(rows)
        except sqlite3.Error as exc:
            raise DatabaseConnectionError(f"Failed to insert incidents: {exc}") from exc

    def query_incidents(
        self,
        severity: Optional[str] = None,
        priority: Optional[str] = None,
        limit: int = 10,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[object] = []
        if severity:
            clauses.append("i.severity = ?")
            params.append(severity.upper())
        if priority:
            clauses.append("i.priority = ?")
            params.append(priority.upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT
                i.id, i.run_id, i.ip_address, i.attack_type,
                i.base_severity, i.severity, i.risk_score, i.z_score,
                i.priority, i.priority_score, i.relative_percentile,
                i.detected_at, i.source_file,
                COALESCE(r.mode, '') AS run_mode
            FROM incidents i
            LEFT JOIN scan_runs r ON i.run_id = r.id
            {where_sql}
            ORDER BY i.priority_score DESC, i.risk_score DESC, i.detected_at DESC
            LIMIT ?
        """
        params.append(int(limit))
        try:
            with self._lock:
                rows = self._conn.execute(sql, params).fetchall()
            return [dict(row) for row in rows]
        except sqlite3.Error as exc:
            raise DatabaseConnectionError(f"Failed to query incidents: {exc}") from exc

    def summary_by_field(self, field: str) -> dict[str, int]:
        allowed = {"severity", "priority", "attack_type", "base_severity"}
        if field not in allowed:
            raise ValueError(f"Unsupported summary field '{field}'")
        sql = f"SELECT {field}, COUNT(*) AS cnt FROM incidents GROUP BY {field} ORDER BY cnt DESC"
        try:
            with self._lock:
                rows = self._conn.execute(sql).fetchall()
            return {str(row[field]): int(row["cnt"]) for row in rows}
        except sqlite3.Error as exc:
            raise DatabaseConnectionError(f"Failed to summarize incidents by {field}: {exc}") from exc

    def summary_by_severity(self) -> dict[str, int]:
        return self.summary_by_field("severity")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> SQLiteIncidentStore:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
