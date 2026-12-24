"""Configurable security rule engine with incident deduplication and cooldowns.

All explanations strictly separate observed facts from rule-based interpretations
and never claim malicious intent or confirmed unique physical identity.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Optional

from src.analyzer import SessionTracker
from src.models import Alert, CorrelatedFrame, DetectedObject, SecurityRulesConfig, ZonePolicy


class SecurityRuleEngine:
    """Evaluates correlated frames and session history against configurable rules."""

    def __init__(self, config: SecurityRulesConfig) -> None:
        self.config = config
        self._alert_counter = 0
        # Maps (alert_type, location, dedup_key) -> timestamp of last emitted alert
        self._last_alert_time: dict[tuple[str, str, str], datetime] = {}

    def _next_alert_id(self) -> str:
        self._alert_counter += 1
        return f"ALT-{self._alert_counter:04d}"

    def is_nighttime(self, timestamp: datetime) -> bool:
        """Return True if timestamp falls within configured nighttime hours."""
        start = self.config.night_start_hour
        end = self.config.night_end_hour
        hour = timestamp.hour
        if start > end:
            return hour >= start or hour < end
        return start <= hour < end

    def _get_zone_policy(self, location: str) -> Optional[ZonePolicy]:
        return self.config.zones.get(location)

    def _is_zone_restricted(self, policy: Optional[ZonePolicy], is_night: bool) -> bool:
        if policy is None:
            return False
        return policy.restricted_always or (is_night and policy.restricted_at_night)

    def _is_in_cooldown(self, key: tuple[str, str, str], timestamp: datetime) -> bool:
        last_time = self._last_alert_time.get(key)
        if last_time is None:
            return False
        elapsed = timestamp - last_time
        return elapsed < timedelta(minutes=self.config.cooldown_minutes)

    def _record_alert_time(self, key: tuple[str, str, str], timestamp: datetime) -> None:
        self._last_alert_time[key] = timestamp

    def evaluate_frame(
        self,
        frame: CorrelatedFrame,
        detections: list[DetectedObject],
        tracker: SessionTracker,
    ) -> list[Alert]:
        """Evaluate all configured security rules for a single processed frame."""
        if not detections:
            return []

        alerts: list[Alert] = []
        is_night = self.is_nighttime(frame.timestamp)
        policy = self._get_zone_policy(frame.location)

        # Rule A: Nighttime loitering in a restricted zone (multi-frame + minimum duration)
        loitering_alert = self._evaluate_nighttime_loitering(
            frame=frame,
            detections=detections,
            tracker=tracker,
            policy=policy,
            is_night=is_night,
        )
        if loitering_alert is not None:
            alerts.append(loitering_alert)

        # Rule B: Presence in an explicitly restricted area
        presence_alert = self._evaluate_restricted_presence(
            frame=frame,
            detections=detections,
            policy=policy,
            is_night=is_night,
        )
        if presence_alert is not None:
            alerts.append(presence_alert)

        # Rule C: Repeated suspicious vehicle observations across frames/zones
        alerts.extend(
            self._evaluate_repeated_suspicious_vehicles(
                frame=frame,
                detections=detections,
                tracker=tracker,
                is_night=is_night,
            )
        )

        return alerts

    def _evaluate_nighttime_loitering(
        self,
        frame: CorrelatedFrame,
        detections: list[DetectedObject],
        tracker: SessionTracker,
        policy: Optional[ZonePolicy],
        is_night: bool,
    ) -> Optional[Alert]:
        if not is_night or not self._is_zone_restricted(policy, is_night=True):
            return None

        person_detections = [d for d in detections if d.object_type == "person"]
        if not person_detections:
            return None

        recent = tracker.get_recent_observations(
            location=frame.location,
            object_type="person",
            reference_time=frame.timestamp,
            window_minutes=self.config.loitering_window_minutes,
        )
        night_obs = [obs for obs in recent if self.is_nighttime(obs.timestamp)]

        if len(night_obs) < self.config.loitering_min_appearances:
            return None

        earliest_ts = night_obs[0].timestamp
        latest_ts = night_obs[-1].timestamp
        duration_minutes = (latest_ts - earliest_ts).total_seconds() / 60.0
        if duration_minutes < self.config.loitering_min_duration_minutes:
            return None

        dedup_key = ("nighttime_loitering", frame.location, "person")
        if self._is_in_cooldown(dedup_key, frame.timestamp):
            return None

        assert policy is not None
        severity = (
            self.config.severities.nighttime_loitering_restricted_always
            if policy.restricted_always
            else self.config.severities.nighttime_loitering
        )

        frame_ids = tuple(dict.fromkeys(obs.frame_number for obs in night_obs))
        observed_facts = tuple(
            [
                f"Person observed {len(night_obs)} times at '{frame.location}' between "
                f"{earliest_ts.strftime('%H:%M:%S')} and {latest_ts.strftime('%H:%M:%S')} "
                f"({duration_minutes:.1f} minutes).",
                f"Associated frame IDs: {', '.join(str(fid) for fid in frame_ids)}.",
                f"Zone '{frame.location}' is configured as restricted during nighttime "
                f"({self.config.night_start_hour:02d}:00–{self.config.night_end_hour:02d}:00).",
            ]
        )
        rule_assumptions = (
            "Rule interpretation: multiple person sightings within the configured window "
            "indicate sustained presence (loitering), without confirming unique individual identity.",
            "No claim of malicious intent is made; alert reflects policy thresholds only.",
        )

        explanation = (
            f"Person detected loitering in restricted area '{frame.location}' during nighttime hours "
            f"({len(night_obs)} observations across {duration_minutes:.1f} minutes)."
        )

        self._record_alert_time(dedup_key, frame.timestamp)
        return Alert(
            alert_id=self._next_alert_id(),
            alert_type="nighttime_loitering",
            severity=severity,
            timestamp=frame.timestamp,
            location=frame.location,
            rule_name="nighttime_loitering",
            explanation=explanation,
            appearance_signature=person_detections[0].appearance_signature,
            frame_number=frame.frame_number,
            frame_ids=frame_ids,
            observations=tuple(person_detections),
            observed_facts=observed_facts,
            rule_assumptions=rule_assumptions,
        )

    def _evaluate_restricted_presence(
        self,
        frame: CorrelatedFrame,
        detections: list[DetectedObject],
        policy: Optional[ZonePolicy],
        is_night: bool,
    ) -> Optional[Alert]:
        if policy is None or not policy.alert_on_presence:
            return None

        dedup_key = ("restricted_area_presence", frame.location, "presence")
        if self._is_in_cooldown(dedup_key, frame.timestamp):
            return None

        severity = (
            self.config.severities.restricted_presence_night
            if is_night
            else self.config.severities.restricted_presence_day
        )
        period_label = "nighttime" if is_night else "daytime"
        summary_items = ", ".join(
            f"{d.colour + ' ' if d.colour != 'unknown' else ''}{d.object_type} ({d.activity})"
            for d in detections
        )
        explanation = (
            f"Object detected in restricted area '{frame.location}' during {period_label} hours: "
            f"{summary_items}."
        )
        observed_facts = (
            f"Frame {frame.frame_number} at {frame.timestamp.isoformat()} correlated to restricted zone '{frame.location}'.",
            f"Observed detections: {summary_items}.",
        )
        rule_assumptions = (
            f"Zone '{frame.location}' has presence alerting enabled in rules.yaml.",
            "Alert reflects location policy sensitivity and does not assert malicious intent.",
        )

        self._record_alert_time(dedup_key, frame.timestamp)
        return Alert(
            alert_id=self._next_alert_id(),
            alert_type="restricted_area_presence",
            severity=severity,
            timestamp=frame.timestamp,
            location=frame.location,
            rule_name="restricted_area_presence",
            explanation=explanation,
            appearance_signature=detections[0].appearance_signature,
            frame_number=frame.frame_number,
            frame_ids=(frame.frame_number,),
            observations=tuple(detections),
            observed_facts=observed_facts,
            rule_assumptions=rule_assumptions,
        )

    def _evaluate_repeated_suspicious_vehicles(
        self,
        frame: CorrelatedFrame,
        detections: list[DetectedObject],
        tracker: SessionTracker,
        is_night: bool,
    ) -> list[Alert]:
        generated: list[Alert] = []
        for det in detections:
            if det.object_type not in self.config.vehicle_types:
                continue

            history = tracker.get_history(appearance_signature=det.appearance_signature)
            if len(history) < self.config.repeated_vehicle_min_appearances:
                continue

            if self.config.ignore_stationary_parked:
                non_parked = [obs for obs in history if obs.activity != "parked"]
                if not non_parked:
                    continue

            # Distinguish normal repeat parking in open lot from suspicious patterns:
            # suspicious if seen at night, in any restricted zone, or across multiple locations.
            distinct_locations = list(dict.fromkeys(obs.location for obs in history))
            any_night = any(self.is_nighttime(obs.timestamp) for obs in history)
            any_restricted = any(
                self._is_zone_restricted(
                    self._get_zone_policy(obs.location),
                    is_night=self.is_nighttime(obs.timestamp),
                )
                for obs in history
            )

            if not (any_night or any_restricted or len(distinct_locations) >= 2):
                continue

            dedup_key = ("repeated_suspicious_activity", frame.location, det.appearance_signature)
            if self._is_in_cooldown(dedup_key, frame.timestamp):
                continue

            severity = (
                self.config.severities.repeated_suspicious_activity_night
                if is_night
                else self.config.severities.repeated_suspicious_activity
            )
            frame_ids = tuple(dict.fromkeys(obs.frame_number for obs in history))
            label = det.appearance_signature.replace("_", " ")
            explanation = (
                f"Repeated observations matching '{label}' ({len(history)} times across "
                f"{', '.join(distinct_locations)}) met suspicious activity criteria."
            )
            observed_facts = (
                f"Visual signature '{det.appearance_signature}' observed {len(history)} times "
                f"in frames {', '.join(str(fid) for fid in frame_ids)}.",
                f"Locations observed: {', '.join(distinct_locations)}.",
            )
            rule_assumptions = (
                f"Matching attributes ('{det.appearance_signature}') group similar-looking vehicles "
                "and do NOT confirm they are the same physical vehicle.",
                "No claim of malicious intent is made; alert reflects configured frequency/context thresholds.",
            )

            self._record_alert_time(dedup_key, frame.timestamp)
            generated.append(
                Alert(
                    alert_id=self._next_alert_id(),
                    alert_type="repeated_suspicious_activity",
                    severity=severity,
                    timestamp=frame.timestamp,
                    location=frame.location,
                    rule_name="repeated_suspicious_activity",
                    explanation=explanation,
                    appearance_signature=det.appearance_signature,
                    frame_number=frame.frame_number,
                    frame_ids=frame_ids,
                    observations=(det,),
                    observed_facts=observed_facts,
                    rule_assumptions=rule_assumptions,
                )
            )

        return generated
