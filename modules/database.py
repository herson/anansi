import json
import os
import sqlite3
import threading
from dataclasses import asdict, dataclass
from typing import Any
from datetime import datetime, timezone

from domain.changes import ScanOptions
from domain.targets import CompletedScan

DEFAULT_DB_PATH = "anansi.db"


@dataclass(frozen=True)
class Schedule:
    """A recurring scan. Stored as plain data so loading it never runs code."""
    id: str
    target: str
    cron: str
    cve: bool


class ScanDatabase:
    def __init__(self, db_path: str | None = None) -> None:
        """
        Args:
            db_path: Path to the SQLite file. Defaults to $ANANSI_DB_PATH, then
                     'anansi.db' in the working directory. Pass ':memory:' for an
                     in-memory DB.
        """
        self.db_path = db_path or os.getenv("ANANSI_DB_PATH") or DEFAULT_DB_PATH
        # Single persistent connection so ':memory:' databases work correctly
        # across multiple method calls. check_same_thread=False allows the
        # background scan thread to write while the web thread reads.
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._init_db()

    def _init_db(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    target       TEXT    NOT NULL,
                    started_at   TEXT    NOT NULL,
                    completed_at TEXT,
                    status       TEXT    NOT NULL DEFAULT 'running',
                    results      TEXT
                )
            """)
            # Added by ADR-0013. Scans saved before it have none and are never used as a baseline.
            columns = {row['name'] for row in self._conn.execute("PRAGMA table_info(scans)")}
            if 'options' not in columns:
                self._conn.execute("ALTER TABLE scans ADD COLUMN options TEXT")
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS schedules (
                    id         TEXT    PRIMARY KEY,
                    target     TEXT    NOT NULL,
                    cron       TEXT    NOT NULL,
                    cve        INTEGER NOT NULL,
                    created_at TEXT    NOT NULL
                )
            """)

    def create_scan(self, target: str) -> int:
        """Insert a new scan record and return its row id."""
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO scans (target, started_at) VALUES (?, ?)",
                (target, datetime.now(timezone.utc).isoformat()),
            )
            if cur.lastrowid is None:
                raise RuntimeError("SQLite did not return an id for the new scan")
            return cur.lastrowid

    def complete_scan(self, scan_id: int, results: list[dict[str, object]], options: ScanOptions) -> None:
        """Mark scan as completed and persist the findings (in JSON form) and how the scan ran."""
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE scans SET status='completed', completed_at=?, results=?, options=? WHERE id=?",
                (
                    datetime.now(timezone.utc).isoformat(),
                    json.dumps(results, default=str),
                    json.dumps(asdict(options)),
                    scan_id,
                ),
            )

    def fail_scan(self, scan_id: int, error: Exception) -> None:
        """Mark scan as failed and store the error message."""
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE scans SET status='failed', completed_at=?, results=? WHERE id=?",
                (
                    datetime.now(timezone.utc).isoformat(),
                    json.dumps({'error': str(error)}),
                    scan_id,
                ),
            )

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        """Return all columns for a single scan, or None if not found."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM scans WHERE id=?", (scan_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_scans(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return recent scans ordered newest-first (no results blob)."""
        with self._lock:
            rows = self._conn.execute(
                """SELECT id, target, started_at, completed_at, status
                   FROM scans ORDER BY id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def completed_scans(self) -> list[CompletedScan]:
        """Every completed scan's id, target and completion time (no results blob)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, target, completed_at FROM scans WHERE status = 'completed'"
            ).fetchall()
            return [CompletedScan(r['id'], r['target'], r['completed_at']) for r in rows]

    def earlier_completed_scans(self, scan_id: int) -> list[dict[str, Any]]:
        """Completed scans with recorded options that started before scan_id, newest first (no results blob)."""
        with self._lock:
            rows = self._conn.execute(
                """SELECT id, target, completed_at, options FROM scans
                   WHERE id < ? AND status = 'completed' AND options IS NOT NULL
                   ORDER BY id DESC""",
                (scan_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def save_schedule(self, schedule: Schedule) -> None:
        """Insert the schedule, replacing any schedule with the same id."""
        with self._lock, self._conn:
            self._conn.execute(
                """INSERT INTO schedules (id, target, cron, cve, created_at) VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET target=excluded.target, cron=excluded.cron, cve=excluded.cve""",
                (schedule.id, schedule.target, schedule.cron, int(schedule.cve),
                 datetime.now(timezone.utc).isoformat()),
            )

    def delete_schedule(self, schedule_id: str) -> bool:
        """Delete a schedule; False if there was none with that id."""
        with self._lock, self._conn:
            return self._conn.execute("DELETE FROM schedules WHERE id=?", (schedule_id,)).rowcount > 0

    def list_schedules(self) -> list[Schedule]:
        """Return every schedule, oldest first."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, target, cron, cve FROM schedules ORDER BY rowid"
            ).fetchall()
            return [Schedule(r['id'], r['target'], r['cron'], bool(r['cve'])) for r in rows]
