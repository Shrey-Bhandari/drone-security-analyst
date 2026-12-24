"""Tests for Milestone 4: SQLite indexing, search filters, integrity, and pipeline persistence."""

from datetime import datetime, timedelta
from pathlib import Path
import sqlite3

import pytest

from src.database import DatabaseManager
from src.models import Alert, CorrelatedFrame, DetectedObject, ProcessedFrame, TelemetryRecord
from src.pipeline import MonitoringPipeline


def _build_sample_processed_frame(
    frame_number: int,
    timestamp: datetime,
    description: str,
    location: str = "main_gate",
    with_telemetry: bool = True,
    detections: list[DetectedObject] | None = None,
    alerts: list[Alert] | None = None,
) -> ProcessedFrame:
    tel = (
        TelemetryRecord(
            timestamp=timestamp,
            latitude=18.5204,
            longitude=73.8567,
            altitude_m=24.0,
            location=location,
        )
        if with_telemetry
        else None
    )
    frame = CorrelatedFrame(
        frame_number=frame_number,
        timestamp=timestamp,
        description=description,
        telemetry=tel,
        telemetry_delta_seconds=0.0 if with_telemetry else None,
    )
    return ProcessedFrame(
        frame=frame,
        detections=detections or [],
        alerts=alerts or [],
    )


def test_database_initialization_creates_tables_and_indexes(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "drone_security.db"
    db = DatabaseManager(db_path)
    # Re-initializing an existing DB should be safe and idempotent
    db.initialize()

    assert db_path.exists()
    with db._connection() as conn:
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table';"
            ).fetchall()
        }
        indexes = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index';"
            ).fetchall()
        }

    assert {"sessions", "telemetry_records", "frames", "object_observations", "alerts", "alert_frames"} <= tables
    assert {"idx_frames_timestamp", "idx_frames_location", "idx_obs_type", "idx_obs_colour", "idx_alerts_severity"} <= indexes


def test_frame_object_and_alert_insertion_and_retrieval(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "test.db")
    t0 = datetime(2026, 12, 24, 23, 15, 0)
    det = DetectedObject(
        object_type="person",
        colour="unknown",
        activity="loitering",
        location="warehouse",
        timestamp=t0,
        appearance_signature="unknown_person",
        observation_count=3,
    )
    alert = Alert(
        alert_id="ALT-0001",
        alert_type="nighttime_loitering",
        severity="CRITICAL",
        timestamp=t0,
        location="warehouse",
        rule_name="nighttime_loitering",
        explanation="Person detected loitering in restricted area 'warehouse' during nighttime hours.",
        appearance_signature="unknown_person",
        frame_number=12,
        frame_ids=(12,),
        observations=(det,),
        observed_facts=("Observed at 23:15:00",),
        rule_assumptions=("No intent claimed",),
    )
    pf = _build_sample_processed_frame(
        frame_number=12,
        timestamp=t0,
        description="A person loitering near the warehouse door.",
        location="warehouse",
        detections=[det],
        alerts=[alert],
    )

    session_id, inserted = db.save_session("night_watch", [pf])
    assert inserted is True

    sessions = db.list_sessions()
    assert len(sessions) == 1
    assert sessions[0]["session_name"] == "night_watch"
    assert sessions[0]["total_frames"] == 1

    frames = db.search_frames(session_id=session_id)
    assert len(frames) == 1
    assert frames[0]["frame_number"] == 12
    assert frames[0]["location"] == "warehouse"
    assert frames[0]["latitude"] == pytest.approx(18.5204)

    objs = db.search_objects(session_id=session_id)
    assert len(objs) == 1
    assert objs[0]["object_type"] == "person"
    assert objs[0]["activity"] == "loitering"
    assert objs[0]["is_confirmed_identity"] is False

    alerts = db.search_alerts(session_id=session_id)
    assert len(alerts) == 1
    assert alerts[0]["alert_id"] == "ALT-0001"
    assert alerts[0]["severity"] == "CRITICAL"
    assert alerts[0]["frame_ids"] == [12]

    with db._connection() as conn:
        bridge_rows = conn.execute("SELECT * FROM alert_frames;").fetchall()
    assert len(bridge_rows) == 1


def test_all_search_filters_and_combined_queries(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "search.db")
    pipeline = MonitoringPipeline(db=db)
    _, _ = pipeline.run_scenario()

    # Frames by time range
    morning_frames = db.search_frames(
        start_time="2026-12-24T09:00:00",
        end_time="2026-12-24T12:00:00",
    )
    assert [f["frame_number"] for f in morning_frames] == [1, 2, 3, 4]

    # Frames by location
    garage_frames = db.search_frames(location="garage")
    assert [f["frame_number"] for f in garage_frames] == [4, 13]

    # Objects by type & colour
    trucks = db.search_objects(object_type="truck")
    assert len(trucks) == 3
    silver_objs = db.search_objects(colour="silver")
    assert len(silver_objs) == 3

    # Combined search: blue trucks near main_gate
    blue_trucks_gate_objs = db.search_objects(
        object_type="truck",
        colour="blue",
        location="main_gate",
    )
    assert len(blue_trucks_gate_objs) == 2
    assert [o["frame_number"] for o in blue_trucks_gate_objs] == [3, 9]

    blue_trucks_gate_frames = db.search_frames(
        object_type="truck",
        colour="blue",
        location="main_gate",
    )
    assert [f["frame_number"] for f in blue_trucks_gate_frames] == [3, 9]

    # Alerts by severity, type, and time range
    critical_alerts = db.search_alerts(severity="CRITICAL")
    assert len(critical_alerts) == 1
    assert critical_alerts[0]["alert_type"] == "nighttime_loitering"

    late_alerts = db.search_alerts(
        start_time="2026-12-24T23:00:00",
        end_time="2026-12-25T01:00:00",
    )
    assert len(late_alerts) == 3  # ALT-0003, ALT-0004, ALT-0005


def test_duplicate_session_prevention_and_multi_session_preservation(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "sessions.db")
    pipeline = MonitoringPipeline(db=db)

    # Run identical scenario twice -> second run must not duplicate rows
    _, _ = pipeline.run_scenario()
    first_id = pipeline.last_session_id
    assert pipeline.last_inserted_new is True

    _, _ = pipeline.run_scenario()
    second_id = pipeline.last_session_id
    assert pipeline.last_inserted_new is False
    assert second_id == first_id
    assert len(db.list_sessions()) == 1
    assert len(db.search_frames()) == 14

    # Running a new distinct session preserves previous sessions
    t_new = datetime(2026, 12, 26, 10, 0, 0)
    custom_pf = _build_sample_processed_frame(
        frame_number=1,
        timestamp=t_new,
        description="A white car entering.",
        location="main_gate",
    )
    third_id, third_new = db.save_session("follow_up_patrol", [custom_pf])
    assert third_new is True
    assert third_id != first_id
    assert len(db.list_sessions()) == 2
    assert len(db.search_frames()) == 15


def test_missing_optional_fields_and_invalid_inputs(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Use a file path"):
        DatabaseManager(":memory:")

    db = DatabaseManager(tmp_path / "missing.db")
    t0 = datetime(2026, 12, 24, 12, 0, 0)
    pf_no_tel = _build_sample_processed_frame(
        frame_number=1,
        timestamp=t0,
        description="A truck spotted with no GPS lock.",
        with_telemetry=False,
        detections=[
            DetectedObject(
                object_type="truck",
                colour="",
                activity="",
                location="unknown",
                timestamp=t0,
                appearance_signature="unknown_truck",
            )
        ],
    )
    session_id, inserted = db.save_session("no_gps_session", [pf_no_tel])
    assert inserted is True

    frames = db.search_frames(session_id=session_id)
    assert len(frames) == 1
    assert frames[0]["telemetry_id"] is None
    assert frames[0]["latitude"] is None
    assert frames[0]["location"] == "unknown"

    with pytest.raises(ValueError, match="Invalid timestamp"):
        db.search_frames(start_time="not-a-timestamp")


def test_transaction_rollback_and_foreign_key_constraints(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "integrity.db")
    t0 = datetime(2026, 12, 24, 10, 0, 0)

    # Duplicate frame_number inside the same session violates UNIQUE(session_id, frame_number)
    # and must roll back the entire session insert (zero partial rows left behind).
    pf1 = _build_sample_processed_frame(1, t0, "Frame one", "main_gate")
    pf_dup = _build_sample_processed_frame(1, t0 + timedelta(minutes=1), "Duplicate frame ID", "main_gate")

    with pytest.raises(sqlite3.IntegrityError):
        db.save_session("broken_session", [pf1, pf_dup], session_key="broken_key")

    assert db.list_sessions() == []
    assert db.search_frames() == []
    assert db.get_telemetry_records() == []

    # Foreign key constraint rejects orphaned frame inserts
    with pytest.raises(sqlite3.IntegrityError):
        with db._connection() as conn:
            conn.execute(
                """
                INSERT INTO frames (session_id, frame_number, timestamp, description, location)
                VALUES (?, ?, ?, ?, ?);
                """,
                (9999, 1, t0.isoformat(), "Orphan frame", "main_gate"),
            )


def test_pipeline_run_and_persist_round_trip(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "pipeline.db")
    pipeline = MonitoringPipeline()
    session_id, inserted_new, session_name, processed = pipeline.run_and_persist(db=db)

    assert inserted_new is True
    assert session_name == "24h_property_patrol_demo"
    assert len(processed) == 14

    stored_session = db.get_session(session_id)
    assert stored_session is not None
    assert stored_session["total_frames"] == 14
    assert len(db.search_alerts(session_id=session_id)) == 5
    assert len(db.get_telemetry_records(session_id=session_id)) == 14
