"""Simulated drone telemetry, scenario loading, and timestamp-based correlation."""

from __future__ import annotations

from bisect import bisect_left
from datetime import datetime, timedelta
import json
from pathlib import Path
import random
from typing import Iterable, Optional, Sequence, Union

from src.models import CorrelatedFrame, RawFrame, TelemetryRecord

DEFAULT_SCENARIO_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "scenarios" / "sample_patrol.json"
)

# Reference GPS waypoints (latitude, longitude, nominal altitude_m) for the 4 property zones
ZONE_WAYPOINTS: dict[str, tuple[float, float, float]] = {
    "main_gate": (18.52040, 73.85670, 25.0),
    "parking_area": (18.52085, 73.85710, 28.0),
    "garage": (18.52120, 73.85695, 22.0),
    "warehouse": (18.52160, 73.85745, 24.5),
}


def generate_telemetry_stream(
    start_time: datetime,
    route_locations: Sequence[str],
    interval_seconds: int = 300,
    seed: Optional[int] = 42,
) -> list[TelemetryRecord]:
    """Generate a synthetic stream of timestamped drone telemetry records.

    Args:
        start_time: Starting timestamp for the simulated monitoring session.
        route_locations: Ordered monitoring zones visited along the patrol route.
        interval_seconds: Spacing between telemetry samples (must be >= 1).
        seed: Random seed for reproducible small GPS/altitude jitter.
    """
    if interval_seconds < 1:
        raise ValueError("interval_seconds must be >= 1.")
    if not route_locations:
        return []

    rng = random.Random(seed)
    records: list[TelemetryRecord] = []

    for idx, location in enumerate(route_locations):
        if location not in ZONE_WAYPOINTS:
            raise ValueError(
                f"Unknown monitoring location '{location}'. "
                f"Supported: {sorted(ZONE_WAYPOINTS.keys())}"
            )
        base_lat, base_lon, base_alt = ZONE_WAYPOINTS[location]
        lat = round(base_lat + rng.uniform(-0.00004, 0.00004), 6)
        lon = round(base_lon + rng.uniform(-0.00004, 0.00004), 6)
        alt = round(base_alt + rng.uniform(-1.5, 1.5), 2)
        ts = start_time + timedelta(seconds=idx * interval_seconds)
        records.append(
            TelemetryRecord(
                timestamp=ts,
                latitude=lat,
                longitude=lon,
                altitude_m=alt,
                location=location,
            )
        )

    return records


def _parse_iso_timestamp(raw_value: object, field_name: str) -> datetime:
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise ValueError(f"Invalid or missing timestamp for {field_name}: {raw_value!r}")
    try:
        return datetime.fromisoformat(raw_value.strip())
    except ValueError as exc:
        raise ValueError(f"Malformed ISO timestamp in {field_name}: {raw_value!r}") from exc


def load_patrol_scenario(
    path: Union[str, Path, None] = None,
) -> tuple[str, list[RawFrame], list[TelemetryRecord]]:
    """Load simulated frames and telemetry records from a JSON scenario file.

    Returns:
        (session_name, frames, telemetry_records)
    """
    scenario_path = Path(path) if path is not None else DEFAULT_SCENARIO_PATH
    if not scenario_path.exists():
        raise FileNotFoundError(f"Scenario file not found: {scenario_path}")

    with scenario_path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)

    if not isinstance(payload, dict):
        raise ValueError("Scenario JSON root must be an object.")

    session_name = str(payload.get("session_name", scenario_path.stem)).strip() or scenario_path.stem

    raw_frames = payload.get("frames", [])
    raw_telemetry = payload.get("telemetry", [])
    if not isinstance(raw_frames, list) or not isinstance(raw_telemetry, list):
        raise ValueError("Scenario JSON 'frames' and 'telemetry' must be lists.")

    frames: list[RawFrame] = []
    seen_frame_numbers: set[int] = set()
    for idx, item in enumerate(raw_frames):
        if not isinstance(item, dict):
            raise ValueError(f"Frame entry at index {idx} must be an object.")
        frame_num = int(item["frame_number"])
        if frame_num in seen_frame_numbers:
            raise ValueError(f"Duplicate frame_number detected: {frame_num}")
        seen_frame_numbers.add(frame_num)

        ts = _parse_iso_timestamp(item.get("timestamp"), f"frames[{idx}].timestamp")
        description = str(item.get("description", ""))
        frames.append(RawFrame(frame_number=frame_num, timestamp=ts, description=description))

    telemetry: list[TelemetryRecord] = []
    for idx, item in enumerate(raw_telemetry):
        if not isinstance(item, dict):
            raise ValueError(f"Telemetry entry at index {idx} must be an object.")
        ts = _parse_iso_timestamp(item.get("timestamp"), f"telemetry[{idx}].timestamp")
        location = str(item.get("location", "")).strip()
        if not location:
            raise ValueError(f"Missing telemetry location at index {idx}")
        telemetry.append(
            TelemetryRecord(
                timestamp=ts,
                latitude=float(item["latitude"]),
                longitude=float(item["longitude"]),
                altitude_m=float(item["altitude_m"]),
                location=location,
            )
        )

    frames.sort(key=lambda f: f.timestamp)
    telemetry.sort(key=lambda t: t.timestamp)
    return session_name, frames, telemetry


def correlate_frames_with_telemetry(
    frames: Iterable[RawFrame],
    telemetry_records: Iterable[TelemetryRecord],
    max_time_diff_seconds: int = 120,
) -> list[CorrelatedFrame]:
    """Match each video frame with the nearest available telemetry record by timestamp.

    If no telemetry record exists or the nearest record is farther away than
    `max_time_diff_seconds`, the frame is preserved with `telemetry=None`.
    """
    sorted_telemetry = sorted(telemetry_records, key=lambda t: t.timestamp)
    tel_timestamps = [t.timestamp for t in sorted_telemetry]

    correlated: list[CorrelatedFrame] = []
    for frame in frames:
        if not sorted_telemetry:
            correlated.append(
                CorrelatedFrame(
                    frame_number=frame.frame_number,
                    timestamp=frame.timestamp,
                    description=frame.description,
                    telemetry=None,
                    telemetry_delta_seconds=None,
                )
            )
            continue

        pos = bisect_left(tel_timestamps, frame.timestamp)
        candidates: list[TelemetryRecord] = []
        if pos < len(sorted_telemetry):
            candidates.append(sorted_telemetry[pos])
        if pos > 0:
            candidates.append(sorted_telemetry[pos - 1])

        nearest = min(
            candidates,
            key=lambda t: abs((frame.timestamp - t.timestamp).total_seconds()),
        )
        delta_seconds = abs((frame.timestamp - nearest.timestamp).total_seconds())

        if delta_seconds <= max_time_diff_seconds:
            correlated.append(
                CorrelatedFrame(
                    frame_number=frame.frame_number,
                    timestamp=frame.timestamp,
                    description=frame.description,
                    telemetry=nearest,
                    telemetry_delta_seconds=delta_seconds,
                )
            )
        else:
            correlated.append(
                CorrelatedFrame(
                    frame_number=frame.frame_number,
                    timestamp=frame.timestamp,
                    description=frame.description,
                    telemetry=None,
                    telemetry_delta_seconds=delta_seconds,
                )
            )

    return correlated
