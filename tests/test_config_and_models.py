"""Tests for Milestone 1: core data models and YAML configuration loading."""

from datetime import datetime
from pathlib import Path

import pytest

from src.config import load_rules_config
from src.models import CorrelatedFrame, DetectedObject, TelemetryRecord


def test_load_default_rules_config() -> None:
    cfg = load_rules_config()

    assert cfg.night_start_hour == 22
    assert cfg.night_end_hour == 5
    assert cfg.max_telemetry_diff_seconds == 120
    assert set(cfg.zones.keys()) == {"main_gate", "parking_area", "garage", "warehouse"}
    assert cfg.zones["warehouse"].restricted_always is True
    assert cfg.zones["main_gate"].restricted_at_night is True
    assert cfg.zones["parking_area"].restricted_at_night is False
    assert cfg.loitering_min_appearances == 3
    assert cfg.loitering_window_minutes == 15
    assert "loitering" in cfg.explicit_loitering_activities
    assert cfg.repeated_vehicle_min_appearances == 3
    assert cfg.ignore_stationary_parked is True
    assert cfg.cooldown_minutes == 10


def test_load_rules_config_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_rules_config(tmp_path / "does_not_exist.yaml")


def test_load_rules_config_invalid_hour(tmp_path: Path) -> None:
    bad_cfg = tmp_path / "bad_rules.yaml"
    bad_cfg.write_text(
        "nighttime:\n  start_hour: 27\n  end_hour: 5\nzones:\n  main_gate: {}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Nighttime hours"):
        load_rules_config(bad_cfg)


def test_load_rules_config_empty_zones(tmp_path: Path) -> None:
    bad_cfg = tmp_path / "no_zones.yaml"
    bad_cfg.write_text("nighttime:\n  start_hour: 22\n  end_hour: 5\n", encoding="utf-8")
    with pytest.raises(ValueError, match="At least one monitoring zone"):
        load_rules_config(bad_cfg)


def test_detected_object_distinguishes_observation_from_identity() -> None:
    obs = DetectedObject(
        object_type="truck",
        colour="blue",
        activity="passing",
        location="main_gate",
        timestamp=datetime(2026, 12, 24, 10, 15, 0),
        appearance_signature="blue_truck",
        observation_count=2,
    )
    assert obs.is_confirmed_identity is False
    assert "not a confirmed unique identity" in obs.identity_note.lower()


def test_correlated_frame_location_property() -> None:
    ts = datetime(2026, 12, 24, 10, 0, 0)
    tel = TelemetryRecord(
        timestamp=ts,
        latitude=18.5204,
        longitude=73.8567,
        altitude_m=25.0,
        location="main_gate",
    )
    with_tel = CorrelatedFrame(
        frame_number=1,
        timestamp=ts,
        description="Blue truck entering main gate",
        telemetry=tel,
        telemetry_delta_seconds=0.0,
    )
    without_tel = CorrelatedFrame(
        frame_number=2,
        timestamp=ts,
        description="Empty road",
        telemetry=None,
        telemetry_delta_seconds=None,
    )
    assert with_tel.location == "main_gate"
    assert without_tel.location == "unknown"
