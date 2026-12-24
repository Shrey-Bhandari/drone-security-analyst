"""SQLite storage, frame/object/alert indexing, and deterministic search queries."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator, Optional, Sequence, Union

from src.models import ProcessedFrame

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "drone_security.db"


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_key TEXT NOT NULL UNIQUE,
    session_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    started_at TEXT,
    ended_at TEXT,
    total_frames INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS telemetry_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    latitude REAL NOT NULL,
    longitude REAL NOT NULL,
    altitude_m REAL NOT NULL,
    location TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS frames (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    frame_number INTEGER NOT NULL,
    telemetry_id INTEGER,
    telemetry_delta_seconds REAL,
    timestamp TEXT NOT NULL,
    description TEXT NOT NULL,
    location TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    FOREIGN KEY (telemetry_id) REFERENCES telemetry_records(id) ON DELETE SET NULL,
    UNIQUE (session_id, frame_number)
);

CREATE TABLE IF NOT EXISTS object_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    frame_db_id INTEGER NOT NULL,
    frame_number INTEGER NOT NULL,
    object_type TEXT NOT NULL,
    colour TEXT,
    activity TEXT,
    location TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    appearance_signature TEXT NOT NULL,
    observation_count INTEGER NOT NULL,
    is_confirmed_identity INTEGER NOT NULL DEFAULT 0,
    identity_note TEXT,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    FOREIGN KEY (frame_db_id) REFERENCES frames(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    alert_id TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    location TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    explanation TEXT NOT NULL,
    appearance_signature TEXT,
    frame_number INTEGER,
    frame_ids_json TEXT NOT NULL,
    observed_facts_json TEXT NOT NULL,
    rule_assumptions_json TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    UNIQUE (session_id, alert_id)
);

CREATE TABLE IF NOT EXISTS alert_frames (
    alert_db_id INTEGER NOT NULL,
    frame_db_id INTEGER NOT NULL,
    PRIMARY KEY (alert_db_id, frame_db_id),
    FOREIGN KEY (alert_db_id) REFERENCES alerts(id) ON DELETE CASCADE,
    FOREIGN KEY (frame_db_id) REFERENCES frames(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_telemetry_session_ts ON telemetry_records(session_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_frames_timestamp ON frames(timestamp);
CREATE INDEX IF NOT EXISTS idx_frames_location ON frames(location);
CREATE INDEX IF NOT EXISTS idx_frames_session ON frames(session_id);
CREATE INDEX IF NOT EXISTS idx_obs_type ON object_observations(object_type);
CREATE INDEX IF NOT EXISTS idx_obs_colour ON object_observations(colour);
CREATE INDEX IF NOT EXISTS idx_obs_location ON object_observations(location);
CREATE INDEX IF NOT EXISTS idx_obs_timestamp ON object_observations(timestamp);
CREATE INDEX IF NOT EXISTS idx_obs_session ON object_observations(session_id);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(alert_type);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_location ON alerts(location);
"""


def _to_iso(value: Optional[Union[datetime, str]]) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, str) and value.strip():
        try:
            return datetime.fromisoformat(value.strip()).isoformat()
        except ValueError as exc:
            raise ValueError(f"Invalid timestamp filter: {value!r}") from exc
    raise ValueError(f"Invalid timestamp filter: {value!r}")


def compute_session_key(
    session_name: str, processed_frames: Sequence[ProcessedFrame]
) -> str:
    """Build a deterministic key so re-running the exact same session avoids duplicates."""
    hasher = hashlib.sha256()
    hasher.update(session_name.encode("utf-8"))
    for pf in processed_frames:
        row = f"|{pf.frame.frame_number}:{pf.frame.timestamp.isoformat()}:{pf.frame.description}"
        hasher.update(row.encode("utf-8"))
    return f"{session_name}::{hasher.hexdigest()[:16]}"


class DatabaseManager:
    """Manages SQLite persistence, indexing, transactions, and deterministic search."""

    def __init__(self, db_path: Union[str, Path, None] = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
        if str(self.db_path) == ":memory:":
            raise ValueError("Use a file path (e.g. tmp_path / 'test.db') so connections close safely.")
        self.initialize()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self) -> None:
        """Safely create database tables and indexes if they do not exist."""
        with self._connection() as conn:
            conn.executescript(SCHEMA_SQL)

    def save_session(
        self,
        session_name: str,
        processed_frames: Sequence[ProcessedFrame],
        session_key: Optional[str] = None,
    ) -> tuple[int, bool]:
        """Persist a complete monitoring session inside a single transaction.

        Returns:
            (session_id, inserted_new): If `session_key` already exists, returns the
            existing `session_id` and `False` without inserting duplicate records.
        """
        clean_name = session_name.strip() if isinstance(session_name, str) and session_name.strip() else "unnamed_session"
        key = session_key.strip() if isinstance(session_key, str) and session_key.strip() else compute_session_key(clean_name, processed_frames)

        started_at = min((pf.frame.timestamp for pf in processed_frames), default=None)
        ended_at = max((pf.frame.timestamp for pf in processed_frames), default=None)

        with self._connection() as conn:
            existing = conn.execute(
                "SELECT id FROM sessions WHERE session_key = ?;",
                (key,),
            ).fetchone()
            if existing is not None:
                return int(existing["id"]), False

            cur = conn.execute(
                """
                INSERT INTO sessions (session_key, session_name, created_at, started_at, ended_at, total_frames)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (
                    key,
                    clean_name,
                    datetime.now().isoformat(timespec="seconds"),
                    started_at.isoformat() if started_at else None,
                    ended_at.isoformat() if ended_at else None,
                    len(processed_frames),
                ),
            )
            session_id = int(cur.lastrowid)

            telemetry_cache: dict[tuple[str, float, float, float, str], int] = {}
            frame_number_to_db_id: dict[int, int] = {}

            for pf in processed_frames:
                frame = pf.frame
                telemetry_id: Optional[int] = None
                if frame.telemetry is not None:
                    tel = frame.telemetry
                    tel_key = (
                        tel.timestamp.isoformat(),
                        tel.latitude,
                        tel.longitude,
                        tel.altitude_m,
                        tel.location,
                    )
                    if tel_key in telemetry_cache:
                        telemetry_id = telemetry_cache[tel_key]
                    else:
                        tel_cur = conn.execute(
                            """
                            INSERT INTO telemetry_records (session_id, timestamp, latitude, longitude, altitude_m, location)
                            VALUES (?, ?, ?, ?, ?, ?);
                            """,
                            (
                                session_id,
                                tel.timestamp.isoformat(),
                                tel.latitude,
                                tel.longitude,
                                tel.altitude_m,
                                tel.location,
                            ),
                        )
                        telemetry_id = int(tel_cur.lastrowid)
                        telemetry_cache[tel_key] = telemetry_id

                frame_cur = conn.execute(
                    """
                    INSERT INTO frames (session_id, frame_number, telemetry_id, telemetry_delta_seconds, timestamp, description, location)
                    VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        session_id,
                        frame.frame_number,
                        telemetry_id,
                        frame.telemetry_delta_seconds,
                        frame.timestamp.isoformat(),
                        frame.description,
                        frame.location,
                    ),
                )
                frame_db_id = int(frame_cur.lastrowid)
                frame_number_to_db_id[frame.frame_number] = frame_db_id

                for det in pf.detections:
                    conn.execute(
                        """
                        INSERT INTO object_observations (
                            session_id, frame_db_id, frame_number, object_type, colour, activity,
                            location, timestamp, appearance_signature, observation_count,
                            is_confirmed_identity, identity_note
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            session_id,
                            frame_db_id,
                            frame.frame_number,
                            det.object_type,
                            det.colour or None,
                            det.activity or None,
                            det.location,
                            det.timestamp.isoformat(),
                            det.appearance_signature,
                            det.observation_count,
                            1 if det.is_confirmed_identity else 0,
                            det.identity_note,
                        ),
                    )

            for pf in processed_frames:
                for alert in pf.alerts:
                    alert_cur = conn.execute(
                        """
                        INSERT INTO alerts (
                            session_id, alert_id, alert_type, severity, timestamp, location,
                            rule_name, explanation, appearance_signature, frame_number,
                            frame_ids_json, observed_facts_json, rule_assumptions_json
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            session_id,
                            alert.alert_id,
                            alert.alert_type or alert.rule_name,
                            alert.severity,
                            alert.timestamp.isoformat(),
                            alert.location,
                            alert.rule_name,
                            alert.explanation,
                            alert.appearance_signature,
                            alert.frame_number,
                            json.dumps(list(alert.frame_ids)),
                            json.dumps(list(alert.observed_facts)),
                            json.dumps(list(alert.rule_assumptions)),
                        ),
                    )
                    alert_db_id = int(alert_cur.lastrowid)
                    linked_numbers = list(alert.frame_ids) if alert.frame_ids else (
                        [alert.frame_number] if alert.frame_number is not None else []
                    )
                    for fnum in linked_numbers:
                        if fnum in frame_number_to_db_id:
                            conn.execute(
                                "INSERT OR IGNORE INTO alert_frames (alert_db_id, frame_db_id) VALUES (?, ?);",
                                (alert_db_id, frame_number_to_db_id[fnum]),
                            )

        return session_id, True

    def list_sessions(self) -> list[dict[str, Any]]:
        """Return all stored monitoring sessions ordered newest first."""
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM sessions ORDER BY id DESC;"
            ).fetchall()
        return [dict(r) for r in rows]

    def get_session(self, session_id: int) -> Optional[dict[str, Any]]:
        """Return a single session record by ID, or None if not found."""
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM sessions WHERE id = ?;",
                (session_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def search_frames(
        self,
        start_time: Optional[Union[datetime, str]] = None,
        end_time: Optional[Union[datetime, str]] = None,
        location: Optional[str] = None,
        object_type: Optional[str] = None,
        colour: Optional[str] = None,
        session_id: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        """Search indexed frames by time range, location, object type, and/or colour."""
        clauses: list[str] = []
        params: list[Any] = []

        start_iso = _to_iso(start_time)
        end_iso = _to_iso(end_time)

        if session_id is not None:
            clauses.append("f.session_id = ?")
            params.append(session_id)
        if start_iso is not None:
            clauses.append("f.timestamp >= ?")
            params.append(start_iso)
        if end_iso is not None:
            clauses.append("f.timestamp <= ?")
            params.append(end_iso)
        if location is not None and location.strip():
            clauses.append("LOWER(f.location) = LOWER(?)")
            params.append(location.strip())

        if object_type is not None or colour is not None:
            sub_clauses = ["o.frame_db_id = f.id"]
            if object_type is not None and object_type.strip():
                sub_clauses.append("LOWER(o.object_type) = LOWER(?)")
                params.append(object_type.strip())
            if colour is not None and colour.strip():
                sub_clauses.append("LOWER(o.colour) = LOWER(?)")
                params.append(colour.strip())
            clauses.append(
                f"EXISTS (SELECT 1 FROM object_observations o WHERE {' AND '.join(sub_clauses)})"
            )

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT
                f.id AS frame_db_id,
                f.session_id,
                f.frame_number,
                f.timestamp,
                f.description,
                f.location,
                f.telemetry_id,
                f.telemetry_delta_seconds,
                t.latitude,
                t.longitude,
                t.altitude_m
            FROM frames f
            LEFT JOIN telemetry_records t ON f.telemetry_id = t.id
            {where_sql}
            ORDER BY f.timestamp ASC, f.frame_number ASC;
        """
        with self._connection() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def search_objects(
        self,
        object_type: Optional[str] = None,
        colour: Optional[str] = None,
        location: Optional[str] = None,
        activity: Optional[str] = None,
        start_time: Optional[Union[datetime, str]] = None,
        end_time: Optional[Union[datetime, str]] = None,
        session_id: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        """Search indexed object observations with optional combined filters."""
        clauses: list[str] = []
        params: list[Any] = []

        start_iso = _to_iso(start_time)
        end_iso = _to_iso(end_time)

        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)
        if object_type is not None and object_type.strip():
            clauses.append("LOWER(object_type) = LOWER(?)")
            params.append(object_type.strip())
        if colour is not None and colour.strip():
            clauses.append("LOWER(colour) = LOWER(?)")
            params.append(colour.strip())
        if location is not None and location.strip():
            clauses.append("LOWER(location) = LOWER(?)")
            params.append(location.strip())
        if activity is not None and activity.strip():
            clauses.append("LOWER(activity) = LOWER(?)")
            params.append(activity.strip())
        if start_iso is not None:
            clauses.append("timestamp >= ?")
            params.append(start_iso)
        if end_iso is not None:
            clauses.append("timestamp <= ?")
            params.append(end_iso)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT *
            FROM object_observations
            {where_sql}
            ORDER BY timestamp ASC, frame_number ASC, id ASC;
        """
        with self._connection() as conn:
            rows = conn.execute(sql, params).fetchall()

        results: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["is_confirmed_identity"] = bool(item["is_confirmed_identity"])
            results.append(item)
        return results

    def search_alerts(
        self,
        severity: Optional[str] = None,
        alert_type: Optional[str] = None,
        location: Optional[str] = None,
        start_time: Optional[Union[datetime, str]] = None,
        end_time: Optional[Union[datetime, str]] = None,
        session_id: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        """Search persisted security alerts by severity, type, location, and time range."""
        clauses: list[str] = []
        params: list[Any] = []

        start_iso = _to_iso(start_time)
        end_iso = _to_iso(end_time)

        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)
        if severity is not None and severity.strip():
            clauses.append("UPPER(severity) = UPPER(?)")
            params.append(severity.strip())
        if alert_type is not None and alert_type.strip():
            clauses.append("LOWER(alert_type) = LOWER(?)")
            params.append(alert_type.strip())
        if location is not None and location.strip():
            clauses.append("LOWER(location) = LOWER(?)")
            params.append(location.strip())
        if start_iso is not None:
            clauses.append("timestamp >= ?")
            params.append(start_iso)
        if end_iso is not None:
            clauses.append("timestamp <= ?")
            params.append(end_iso)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT *
            FROM alerts
            {where_sql}
            ORDER BY timestamp ASC, id ASC;
        """
        with self._connection() as conn:
            rows = conn.execute(sql, params).fetchall()

        results: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["frame_ids"] = json.loads(item.pop("frame_ids_json"))
            item["observed_facts"] = json.loads(item.pop("observed_facts_json"))
            item["rule_assumptions"] = json.loads(item.pop("rule_assumptions_json"))
            results.append(item)
        return results

    def get_telemetry_records(self, session_id: Optional[int] = None) -> list[dict[str, Any]]:
        """Retrieve telemetry records optionally filtered by session ID."""
        with self._connection() as conn:
            if session_id is not None:
                rows = conn.execute(
                    "SELECT * FROM telemetry_records WHERE session_id = ? ORDER BY timestamp ASC;",
                    (session_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM telemetry_records ORDER BY timestamp ASC;"
                ).fetchall()
        return [dict(r) for r in rows]
