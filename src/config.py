"""Configuration loader and validator for security rules."""

from __future__ import annotations

from pathlib import Path
from typing import Union

import yaml

from src.models import SecurityRulesConfig, SeverityConfig, ZonePolicy

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "config" / "rules.yaml"


def load_rules_config(path: Union[str, Path, None] = None) -> SecurityRulesConfig:
    """Load and validate security rules from a YAML file.

    Raises:
        FileNotFoundError: If the config file does not exist.
        ValueError: If required fields or numeric ranges are invalid.
    """
    config_path = Path(path) if path is not None else DEFAULT_RULES_PATH
    if not config_path.exists():
        raise FileNotFoundError(f"Rules config file not found: {config_path}")

    with config_path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)

    if not isinstance(raw, dict):
        raise ValueError("Rules config must be a YAML mapping at the root.")

    night = raw.get("nighttime", {})
    night_start = int(night.get("start_hour", 22))
    night_end = int(night.get("end_hour", 5))
    if not (0 <= night_start <= 23) or not (0 <= night_end <= 23):
        raise ValueError("Nighttime hours must be between 0 and 23.")

    corr = raw.get("telemetry_correlation", {})
    max_diff = int(corr.get("max_time_diff_seconds", 120))
    if max_diff < 0:
        raise ValueError("max_time_diff_seconds must be non-negative.")

    raw_zones = raw.get("zones", {})
    if not isinstance(raw_zones, dict) or not raw_zones:
        raise ValueError("At least one monitoring zone must be configured.")

    zones: dict[str, ZonePolicy] = {}
    for zone_name, zone_data in raw_zones.items():
        zone_data = zone_data or {}
        restricted_always = bool(zone_data.get("restricted_always", False))
        zones[str(zone_name)] = ZonePolicy(
            name=str(zone_name),
            restricted_always=restricted_always,
            restricted_at_night=bool(zone_data.get("restricted_at_night", False)),
            alert_on_presence=bool(zone_data.get("alert_on_presence", restricted_always)),
            description=str(zone_data.get("description", "")),
        )

    loitering = raw.get("loitering", {})
    loitering_min = int(loitering.get("min_appearances", 3))
    loitering_min_duration = int(loitering.get("min_duration_minutes", 5))
    loitering_window = int(loitering.get("window_minutes", 15))
    if loitering_min < 1 or loitering_window < 1 or loitering_min_duration < 0:
        raise ValueError("Loitering thresholds must be valid positive values.")

    explicit_activities = tuple(
        str(a).strip().lower()
        for a in loitering.get("explicit_activities", ["loitering", "lingering"])
    )

    rep_veh = raw.get("repeated_vehicle", {})
    rep_min = int(rep_veh.get("min_appearances", 3))
    if rep_min < 1:
        raise ValueError("repeated_vehicle.min_appearances must be >= 1.")

    vehicle_types = tuple(
        str(v).strip().lower()
        for v in rep_veh.get("vehicle_types", ["car", "truck", "motorcycle"])
    )
    ignore_parked = bool(rep_veh.get("ignore_stationary_parked", True))

    valid_severities = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    raw_sev = raw.get("severities", {}) or {}
    severities = SeverityConfig(
        nighttime_loitering=str(raw_sev.get("nighttime_loitering", "HIGH")).upper(),
        nighttime_loitering_restricted_always=str(
            raw_sev.get("nighttime_loitering_restricted_always", "CRITICAL")
        ).upper(),
        restricted_presence_day=str(raw_sev.get("restricted_presence_day", "MEDIUM")).upper(),
        restricted_presence_night=str(raw_sev.get("restricted_presence_night", "HIGH")).upper(),
        repeated_suspicious_activity=str(
            raw_sev.get("repeated_suspicious_activity", "MEDIUM")
        ).upper(),
        repeated_suspicious_activity_night=str(
            raw_sev.get("repeated_suspicious_activity_night", "HIGH")
        ).upper(),
    )
    for sev_value in (
        severities.nighttime_loitering,
        severities.nighttime_loitering_restricted_always,
        severities.restricted_presence_day,
        severities.restricted_presence_night,
        severities.repeated_suspicious_activity,
        severities.repeated_suspicious_activity_night,
    ):
        if sev_value not in valid_severities:
            raise ValueError(f"Invalid severity level '{sev_value}'. Expected one of {valid_severities}.")

    cooldown = int(raw.get("cooldown_minutes", 10))
    if cooldown < 0:
        raise ValueError("cooldown_minutes must be >= 0.")

    return SecurityRulesConfig(
        night_start_hour=night_start,
        night_end_hour=night_end,
        max_telemetry_diff_seconds=max_diff,
        zones=zones,
        loitering_min_appearances=loitering_min,
        loitering_min_duration_minutes=loitering_min_duration,
        loitering_window_minutes=loitering_window,
        explicit_loitering_activities=explicit_activities,
        repeated_vehicle_min_appearances=rep_min,
        vehicle_types=vehicle_types,
        ignore_stationary_parked=ignore_parked,
        cooldown_minutes=cooldown,
        severities=severities,
    )
