"""Tests for Milestone 3: configurable security rules, loitering, cooldowns, and pipeline."""

from datetime import datetime, timedelta
from pathlib import Path

from src.config import load_rules_config
from src.models import CorrelatedFrame, TelemetryRecord
from src.pipeline import MonitoringPipeline


def _make_correlated_frame(
    frame_number: int,
    timestamp: datetime,
    description: str,
    location: str = "main_gate",
    with_telemetry: bool = True,
) -> CorrelatedFrame:
    telemetry = (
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
    return CorrelatedFrame(
        frame_number=frame_number,
        timestamp=timestamp,
        description=description,
        telemetry=telemetry,
        telemetry_delta_seconds=0.0 if with_telemetry else None,
    )


def test_brief_daytime_presence_no_nighttime_loitering_alert() -> None:
    pipeline = MonitoringPipeline()
    t0 = datetime(2026, 12, 24, 14, 0, 0)
    frames = [
        _make_correlated_frame(1, t0, "A person walking near the gate.", "main_gate"),
        _make_correlated_frame(2, t0 + timedelta(minutes=4), "A person lingering near the gate.", "main_gate"),
        _make_correlated_frame(3, t0 + timedelta(minutes=8), "A person loitering near the gate.", "main_gate"),
    ]
    results = pipeline.process_frames(frames)
    all_alerts = [a for r in results for a in r.alerts]
    assert all_alerts == []


def test_brief_nighttime_presence_does_not_trigger_loitering_alert() -> None:
    # Case 1: Single nighttime appearance (even with explicit word "loitering")
    pipeline_single = MonitoringPipeline()
    t_night = datetime(2026, 12, 24, 23, 10, 0)
    res_single = pipeline_single.process_frame(
        _make_correlated_frame(1, t_night, "A person loitering near the entrance.", "main_gate")
    )
    assert res_single.alerts == []

    # Case 2: Multiple observations within too short a time span (< 5 min minimum duration)
    pipeline_short = MonitoringPipeline()
    short_frames = [
        _make_correlated_frame(1, t_night, "A person walking near the entrance.", "main_gate"),
        _make_correlated_frame(2, t_night + timedelta(minutes=1), "A person lingering.", "main_gate"),
        _make_correlated_frame(3, t_night + timedelta(minutes=2), "A person loitering.", "main_gate"),
    ]
    short_alerts = [a for r in pipeline_short.process_frames(short_frames) for a in r.alerts]
    assert not any(a.alert_type == "nighttime_loitering" for a in short_alerts)

    # Case 3: Only 2 observations across 6 minutes (< min_appearances=3)
    pipeline_two = MonitoringPipeline()
    two_frames = [
        _make_correlated_frame(1, t_night, "A person walking near the entrance.", "main_gate"),
        _make_correlated_frame(2, t_night + timedelta(minutes=6), "A person loitering.", "main_gate"),
    ]
    two_alerts = [a for r in pipeline_two.process_frames(two_frames) for a in r.alerts]
    assert not any(a.alert_type == "nighttime_loitering" for a in two_alerts)


def test_sustained_nighttime_presence_triggers_loitering_alert() -> None:
    pipeline = MonitoringPipeline()
    t0 = datetime(2026, 12, 24, 23, 10, 0)
    frames = [
        _make_correlated_frame(10, t0, "A person walking near the fence.", "main_gate"),
        _make_correlated_frame(11, t0 + timedelta(minutes=4), "A person lingering near the fence.", "main_gate"),
        _make_correlated_frame(12, t0 + timedelta(minutes=8), "A person loitering near the fence.", "main_gate"),
    ]
    results = pipeline.process_frames(frames)
    alerts = [a for r in results for a in r.alerts]

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.alert_id == "ALT-0001"
    assert alert.alert_type == "nighttime_loitering"
    assert alert.severity == "HIGH"
    assert alert.location == "main_gate"
    assert alert.frame_ids == (10, 11, 12)
    assert len(alert.observations) == 1
    assert "person detected loitering in restricted area" in alert.explanation.lower()
    assert "malicious" not in alert.explanation.lower()
    assert len(alert.observed_facts) >= 1
    assert len(alert.rule_assumptions) >= 1


def test_presence_in_restricted_area_applies_configurable_severity(tmp_path: Path) -> None:
    # Default config: warehouse daytime -> MEDIUM, warehouse nighttime -> HIGH
    day_pipeline = MonitoringPipeline()
    day_res = day_pipeline.process_frame(
        _make_correlated_frame(1, datetime(2026, 12, 24, 14, 0, 0), "A person walking.", "warehouse")
    )
    assert len(day_res.alerts) == 1
    assert day_res.alerts[0].alert_type == "restricted_area_presence"
    assert day_res.alerts[0].severity == "MEDIUM"

    night_pipeline = MonitoringPipeline()
    night_res = night_pipeline.process_frame(
        _make_correlated_frame(2, datetime(2026, 12, 24, 23, 30, 0), "A black sedan idling.", "garage")
    )
    assert len(night_res.alerts) == 1
    assert night_res.alerts[0].alert_type == "restricted_area_presence"
    assert night_res.alerts[0].severity == "HIGH"

    # Custom config overrides severity level
    custom_cfg = tmp_path / "custom_rules.yaml"
    custom_cfg.write_text(
        """
nighttime:
  start_hour: 22
  end_hour: 5
zones:
  warehouse:
    restricted_always: true
    restricted_at_night: true
    alert_on_presence: true
severities:
  restricted_presence_day: "CRITICAL"
cooldown_minutes: 10
""",
        encoding="utf-8",
    )
    custom_pipeline = MonitoringPipeline(load_rules_config(custom_cfg))
    custom_res = custom_pipeline.process_frame(
        _make_correlated_frame(3, datetime(2026, 12, 24, 11, 0, 0), "A truck arriving.", "warehouse")
    )
    assert custom_res.alerts[0].severity == "CRITICAL"


def test_multiple_frames_from_one_incident_deduplicated_during_cooldown() -> None:
    pipeline = MonitoringPipeline()
    t0 = datetime(2026, 12, 24, 23, 10, 0)
    # Four consecutive frames within 6 minutes at warehouse (< 10 min cooldown):
    # - restricted_area_presence fires once on frame 1 (frames 2,3,4 suppressed by cooldown)
    # - nighttime_loitering fires once on frame 3 (frame 4 suppressed by cooldown)
    frames = [
        _make_correlated_frame(1, t0, "A person walking.", "warehouse"),
        _make_correlated_frame(2, t0 + timedelta(minutes=3), "A person lingering.", "warehouse"),
        _make_correlated_frame(3, t0 + timedelta(minutes=5), "A person loitering.", "warehouse"),
        _make_correlated_frame(4, t0 + timedelta(minutes=6), "A person loitering.", "warehouse"),
    ]
    results = pipeline.process_frames(frames)
    alerts = [a for r in results for a in r.alerts]

    presence_alerts = [a for a in alerts if a.alert_type == "restricted_area_presence"]
    loiter_alerts = [a for a in alerts if a.alert_type == "nighttime_loitering"]

    assert len(presence_alerts) == 1
    assert len(loiter_alerts) == 1
    assert loiter_alerts[0].severity == "CRITICAL"  # warehouse is restricted_always=True
    assert len({a.alert_id for a in alerts}) == 2


def test_new_incident_after_cooldown_generates_new_alert() -> None:
    pipeline = MonitoringPipeline()
    t0 = datetime(2026, 12, 25, 0, 10, 0)
    frames = [
        _make_correlated_frame(1, t0, "A white car entering.", "garage"),
        # 5 minutes later -> inside 10-minute cooldown -> suppressed
        _make_correlated_frame(2, t0 + timedelta(minutes=5), "A white car idling.", "garage"),
        # 12 minutes after t0 -> past 10-minute cooldown -> new alert generated
        _make_correlated_frame(3, t0 + timedelta(minutes=12), "A red truck arriving.", "garage"),
    ]
    results = pipeline.process_frames(frames)
    presence_alerts = [
        a for r in results for a in r.alerts if a.alert_type == "restricted_area_presence"
    ]
    assert len(presence_alerts) == 2
    assert presence_alerts[0].frame_ids == (1,)
    assert presence_alerts[1].frame_ids == (3,)
    assert presence_alerts[0].alert_id != presence_alerts[1].alert_id


def test_missing_telemetry_and_incomplete_observations_handled_safely() -> None:
    pipeline = MonitoringPipeline()
    t0 = datetime(2026, 12, 24, 23, 0, 0)
    frames = [
        # Missing telemetry -> location='unknown'
        _make_correlated_frame(1, t0, "A person spotted.", with_telemetry=False),
        _make_correlated_frame(2, t0 + timedelta(minutes=6), "A truck spotted.", with_telemetry=False),
        # Incomplete observation (unknown colour & activity) in restricted warehouse
        _make_correlated_frame(3, t0 + timedelta(minutes=12), "A person.", location="warehouse"),
    ]
    results = pipeline.process_frames(frames)

    assert results[0].detections[0].colour == "unknown"
    assert results[0].detections[0].activity == "unknown"
    assert results[0].alerts == []
    assert results[1].alerts == []
    assert len(results[2].alerts) == 1
    assert results[2].alerts[0].location == "warehouse"


def test_normal_activity_in_non_restricted_locations_produces_no_alerts() -> None:
    pipeline = MonitoringPipeline()
    t0 = datetime(2026, 12, 24, 9, 0, 0)
    frames = [
        _make_correlated_frame(1, t0, "A silver car parked in bay 4.", "parking_area"),
        _make_correlated_frame(2, t0 + timedelta(minutes=30), "A person walking to a vehicle.", "parking_area"),
        _make_correlated_frame(3, t0 + timedelta(minutes=60), "A silver car parked in bay 4.", "parking_area"),
        _make_correlated_frame(4, t0 + timedelta(minutes=120), "A silver car parked in bay 4.", "parking_area"),
        _make_correlated_frame(5, t0 + timedelta(minutes=150), "A white sedan entering.", "main_gate"),
        _make_correlated_frame(6, datetime(2026, 12, 24, 23, 45, 0), "A silver car parked in bay 1.", "parking_area"),
    ]
    results = pipeline.process_frames(frames)
    alerts = [a for r in results for a in r.alerts]
    assert alerts == []


def test_sample_patrol_scenario_end_to_end_pipeline() -> None:
    pipeline = MonitoringPipeline()
    session_name, results = pipeline.run_scenario()
    alerts = [a for r in results for a in r.alerts]

    assert session_name == "24h_property_patrol_demo"
    assert len(results) == 14

    alert_types = [a.alert_type for a in alerts]
    assert "restricted_area_presence" in alert_types
    assert "repeated_suspicious_activity" in alert_types
    assert "nighttime_loitering" in alert_types

    # Frame 10, 11, 12 nighttime loitering at warehouse should produce 1 CRITICAL alert
    loiter = [a for a in alerts if a.alert_type == "nighttime_loitering"]
    assert len(loiter) == 1
    assert loiter[0].severity == "CRITICAL"
    assert loiter[0].frame_ids == (10, 11, 12)

    # Normal daytime frames 1, 2, 3, 4, 5, 7, 8, 14 should generate zero alerts
    alerted_frames = {a.frame_number for a in alerts}
    for quiet_frame in (1, 2, 3, 4, 5, 7, 8, 14):
        assert quiet_frame not in alerted_frames
