"""Tests for Milestone 2: text-based frame analyzer and temporal session tracker."""

from datetime import datetime, timedelta

import pytest

from src.analyzer import FrameAnalyzer, SessionTracker
from src.models import CorrelatedFrame, TelemetryRecord
from src.simulator import correlate_frames_with_telemetry, load_patrol_scenario


def _make_frame(frame_number: int, offset_minutes: int, description: str, location: str = "main_gate") -> CorrelatedFrame:
    ts = datetime(2026, 12, 24, 10, 0, 0) + timedelta(minutes=offset_minutes)
    tel = TelemetryRecord(
        timestamp=ts,
        latitude=18.5204,
        longitude=73.8567,
        altitude_m=25.0,
        location=location,
    )
    return CorrelatedFrame(
        frame_number=frame_number,
        timestamp=ts,
        description=description,
        telemetry=tel,
        telemetry_delta_seconds=0.0,
    )


@pytest.mark.parametrize(
    ("text", "expected_type"),
    [
        ("A person walking near the fence.", "person"),
        ("A white car entering the driveway.", "car"),
        ("A blue truck passing the barrier.", "truck"),
        ("A red motorcycle exiting onto the road.", "motorcycle"),
    ],
)
def test_supported_object_types(text: str, expected_type: str) -> None:
    analyzer = FrameAnalyzer()
    dets = analyzer.extract_detections(text, "main_gate", datetime(2026, 12, 24, 10, 0, 0))
    assert len(dets) == 1
    assert dets[0].object_type == expected_type


def test_colour_extraction_and_normalization() -> None:
    analyzer = FrameAnalyzer()
    ts = datetime(2026, 12, 24, 10, 0, 0)

    gray_car = analyzer.extract_detections("A gray sedan parked in bay 2.", "parking_area", ts)
    assert gray_car[0].colour == "grey"

    navy_truck = analyzer.extract_detections("A navy pickup arriving at the gate.", "main_gate", ts)
    assert navy_truck[0].colour == "blue"

    person_jacket = analyzer.extract_detections("A person wearing a red jacket loitering.", "warehouse", ts)
    assert person_jacket[0].object_type == "person"
    assert person_jacket[0].colour == "red"
    assert person_jacket[0].activity == "loitering"

    # "in the dark" must not falsely assign colour "dark"
    dark_scene = analyzer.extract_detections("A person walking near the door in the dark.", "warehouse", ts)
    assert dark_scene[0].colour == "unknown"


@pytest.mark.parametrize(
    ("text", "expected_type"),
    [
        ("A blue pickup truck unloading boxes.", "truck"),
        ("A delivery van arriving.", "truck"),
        ("A silver sedan parked.", "car"),
        ("A black SUV idling.", "car"),
        ("A black motorbike parked.", "motorcycle"),
        ("A yellow scooter passing.", "motorcycle"),
        ("A pedestrian crossing the lane.", "person"),
        ("A worker walking outside.", "person"),
    ],
)
def test_synonym_handling_and_no_double_counting(text: str, expected_type: str) -> None:
    analyzer = FrameAnalyzer()
    dets = analyzer.extract_detections(text, "main_gate", datetime(2026, 12, 24, 10, 0, 0))
    assert len(dets) == 1
    assert dets[0].object_type == expected_type


def test_word_boundary_prevents_false_positives() -> None:
    analyzer = FrameAnalyzer()
    ts = datetime(2026, 12, 24, 11, 0, 0)

    false_positive_traps = (
        "Empty cargo area with cardboard boxes, wooden carts, and maintenance scaffolding."
    )
    assert analyzer.extract_detections(false_positive_traps, "warehouse", ts) == []


def test_negated_phrases_produce_no_detections() -> None:
    analyzer = FrameAnalyzer()
    ts = datetime(2026, 12, 25, 2, 15, 0)

    dets = analyzer.extract_detections(
        "Perimeter lights clear; no vehicles or pedestrians visible.",
        "main_gate",
        ts,
    )
    assert dets == []


def test_missing_colour_or_activity_defaults_safely() -> None:
    analyzer = FrameAnalyzer()
    dets = analyzer.extract_detections("A truck was spotted.", "garage", datetime(2026, 12, 24, 12, 0, 0))
    assert len(dets) == 1
    assert dets[0].object_type == "truck"
    assert dets[0].colour == "unknown"
    assert dets[0].activity == "unknown"
    assert dets[0].appearance_signature == "unknown_truck"


def test_multiple_objects_in_one_frame_keep_local_context() -> None:
    analyzer = FrameAnalyzer()
    dets = analyzer.extract_detections(
        "A blue pickup unloading supplies near the loading dock while a worker is walking nearby.",
        "warehouse",
        datetime(2026, 12, 24, 14, 45, 0),
    )
    assert len(dets) == 2

    truck_det, person_det = dets[0], dets[1]
    assert truck_det.object_type == "truck"
    assert truck_det.colour == "blue"
    assert truck_det.activity == "unloading"

    assert person_det.object_type == "person"
    assert person_det.colour == "unknown"
    assert person_det.activity == "walking"


def test_repeated_observations_tracked_cautiously_across_frames() -> None:
    tracker = SessionTracker()
    f1 = _make_frame(1, 0, "A blue truck passing the gate.", "main_gate")
    f2 = _make_frame(2, 30, "A blue pickup unloading crates.", "warehouse")
    f3 = _make_frame(3, 120, "A blue truck exiting the gate.", "main_gate")

    d1 = tracker.process_frame(f1)
    d2 = tracker.process_frame(f2)
    d3 = tracker.process_frame(f3)

    assert d1[0].observation_count == 1
    assert d2[0].observation_count == 2
    assert d3[0].observation_count == 3
    assert tracker.get_signature_count("blue_truck") == 3

    for det in (d1[0], d2[0], d3[0]):
        assert det.appearance_signature == "blue_truck"
        assert det.is_confirmed_identity is False
        assert "does not confirm" in det.identity_note.lower() or "do not establish" in det.identity_note.lower()


@pytest.mark.parametrize("bad_desc", ["", "   ", None, "12345 !!! ???", "Clear sky and quiet trees."])
def test_unknown_and_malformed_descriptions_do_not_crash(bad_desc) -> None:
    analyzer = FrameAnalyzer()
    dets = analyzer.extract_detections(bad_desc, "parking_area", datetime(2026, 12, 24, 15, 0, 0))
    assert dets == []


def test_end_to_end_sample_patrol_through_simulator_and_tracker() -> None:
    _, frames, telemetry = load_patrol_scenario()
    correlated = correlate_frames_with_telemetry(frames, telemetry, max_time_diff_seconds=120)
    tracker = SessionTracker()
    results = tracker.process_frames(correlated)

    assert len(results) == len(frames)
    assert all(cf.telemetry is not None for cf in correlated)
    assert tracker.get_signature_count("blue_truck") == 3
    assert tracker.total_observations >= 10
