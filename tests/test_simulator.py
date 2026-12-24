"""Tests for Milestone 2: telemetry simulator, scenario loading, and timestamp correlation."""

from datetime import datetime, timedelta
from pathlib import Path
import json

import pytest

from src.models import RawFrame, TelemetryRecord
from src.simulator import (
    correlate_frames_with_telemetry,
    generate_telemetry_stream,
    load_patrol_scenario,
)


def test_generate_telemetry_stream_covers_all_locations() -> None:
    start = datetime(2026, 12, 24, 10, 0, 0)
    route = ["main_gate", "parking_area", "garage", "warehouse"]
    records = generate_telemetry_stream(start, route, interval_seconds=180, seed=7)

    assert len(records) == 4
    assert [r.location for r in records] == route
    assert [r.timestamp for r in records] == [
        start + timedelta(seconds=180 * i) for i in range(4)
    ]
    for rec in records:
        assert 18.0 < rec.latitude < 19.0
        assert 73.0 < rec.longitude < 74.0
        assert rec.altitude_m > 15.0


def test_generate_telemetry_invalid_inputs() -> None:
    start = datetime(2026, 12, 24, 10, 0, 0)
    with pytest.raises(ValueError, match="Unknown monitoring location"):
        generate_telemetry_stream(start, ["rooftop"])
    with pytest.raises(ValueError, match="interval_seconds"):
        generate_telemetry_stream(start, ["main_gate"], interval_seconds=0)


def test_load_sample_patrol_scenario() -> None:
    session_name, frames, telemetry = load_patrol_scenario()

    assert session_name == "24h_property_patrol_demo"
    assert len(frames) >= 14
    assert len(telemetry) >= 14

    # Unique frame IDs and consistent ordering
    frame_ids = [f.frame_number for f in frames]
    assert len(frame_ids) == len(set(frame_ids))
    assert frames == sorted(frames, key=lambda f: f.timestamp)

    # Covers all 4 required locations and both day & night observations
    locations = {t.location for t in telemetry}
    assert locations == {"main_gate", "parking_area", "garage", "warehouse"}
    hours = {f.timestamp.hour for f in frames}
    assert any(9 <= h <= 18 for h in hours)
    assert any(h >= 22 or h <= 4 for h in hours)


def test_load_patrol_scenario_rejects_duplicate_frame_id(tmp_path: Path) -> None:
    bad_json = tmp_path / "dup.json"
    bad_json.write_text(
        json.dumps(
            {
                "session_name": "dup_test",
                "telemetry": [],
                "frames": [
                    {"frame_number": 1, "timestamp": "2026-12-24T10:00:00", "description": "Car"},
                    {"frame_number": 1, "timestamp": "2026-12-24T10:05:00", "description": "Truck"},
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate frame_number"):
        load_patrol_scenario(bad_json)


def test_correlate_frames_with_nearest_telemetry() -> None:
    t0 = datetime(2026, 12, 24, 12, 0, 0)
    frames = [
        RawFrame(frame_number=1, timestamp=t0 + timedelta(seconds=10), description="Blue truck"),
        RawFrame(frame_number=2, timestamp=t0 + timedelta(seconds=55), description="Person walking"),
        RawFrame(frame_number=3, timestamp=t0 + timedelta(minutes=10), description="Stale frame"),
    ]
    telemetry = [
        TelemetryRecord(timestamp=t0 + timedelta(seconds=60), latitude=18.521, longitude=73.857, altitude_m=24.0, location="warehouse"),
        TelemetryRecord(timestamp=t0, latitude=18.520, longitude=73.856, altitude_m=25.0, location="main_gate"),
    ]

    correlated = correlate_frames_with_telemetry(frames, telemetry, max_time_diff_seconds=120)
    assert len(correlated) == 3

    assert correlated[0].location == "main_gate"
    assert correlated[0].telemetry_delta_seconds == 10.0

    assert correlated[1].location == "warehouse"
    assert correlated[1].telemetry_delta_seconds == 5.0

    # Frame 3 is 540s away from latest telemetry -> exceeds 120s tolerance
    assert correlated[2].telemetry is None
    assert correlated[2].location == "unknown"
    assert correlated[2].telemetry_delta_seconds == 540.0


def test_correlate_frames_handles_empty_telemetry() -> None:
    frames = [RawFrame(frame_number=1, timestamp=datetime(2026, 12, 24, 12, 0, 0), description="Test")]
    correlated = correlate_frames_with_telemetry(frames, [])
    assert len(correlated) == 1
    assert correlated[0].telemetry is None
    assert correlated[0].telemetry_delta_seconds is None
