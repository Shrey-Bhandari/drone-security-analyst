"""Simulated video frame parser and session-level temporal context tracker.

Note: This module parses simulated text descriptions (not real computer vision).
Repeated observations with matching visual traits are grouped by
`appearance_signature` without claiming confirmed unique physical identity.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
import re
from typing import Iterable, Optional

from src.models import CorrelatedFrame, DetectedObject

# Longest/compound aliases appear first so e.g. "pickup truck" matches once as "truck".
OBJECT_SYNONYMS: tuple[tuple[str, str], ...] = (
    ("pickup truck", "truck"),
    ("delivery truck", "truck"),
    ("cargo truck", "truck"),
    ("delivery van", "truck"),
    ("cargo van", "truck"),
    ("sports car", "car"),
    ("patrol car", "car"),
    ("police car", "car"),
    ("motorcycles", "motorcycle"),
    ("motorcycle", "motorcycle"),
    ("motorbikes", "motorcycle"),
    ("motorbike", "motorcycle"),
    ("scooters", "motorcycle"),
    ("scooter", "motorcycle"),
    ("pedestrians", "person"),
    ("pedestrian", "person"),
    ("individuals", "person"),
    ("individual", "person"),
    ("suspicious person", "person"),
    ("people", "person"),
    ("person", "person"),
    ("workers", "person"),
    ("worker", "person"),
    ("visitors", "person"),
    ("visitor", "person"),
    ("guards", "person"),
    ("guard", "person"),
    ("intruders", "person"),
    ("intruder", "person"),
    ("suspects", "person"),
    ("suspect", "person"),
    ("figures", "person"),
    ("figure", "person"),
    ("someone", "person"),
    ("woman", "person"),
    ("women", "person"),
    ("man", "person"),
    ("men", "person"),
    ("trucks", "truck"),
    ("truck", "truck"),
    ("pickups", "truck"),
    ("pickup", "truck"),
    ("lorries", "truck"),
    ("lorry", "truck"),
    ("vans", "truck"),
    ("van", "truck"),
    ("sedans", "car"),
    ("sedan", "car"),
    ("suvs", "car"),
    ("suv", "car"),
    ("hatchbacks", "car"),
    ("hatchback", "car"),
    ("coupes", "car"),
    ("coupe", "car"),
    ("cars", "car"),
    ("car", "car"),
)

COLOUR_SYNONYMS: dict[str, str] = {
    "blue": "blue",
    "navy": "blue",
    "red": "red",
    "maroon": "red",
    "black": "black",
    "white": "white",
    "silver": "silver",
    "grey": "grey",
    "gray": "grey",
    "green": "green",
    "yellow": "yellow",
    "orange": "orange",
    "brown": "brown",
    "tan": "beige",
    "beige": "beige",
    "gold": "gold",
}

ACTIVITY_SYNONYMS: tuple[tuple[str, str], ...] = (
    ("pulling in", "entering"),
    ("pulling out", "exiting"),
    ("loitering", "loitering"),
    ("loiter", "loitering"),
    ("lingering", "loitering"),
    ("linger", "loitering"),
    ("prowling", "loitering"),
    ("pacing", "loitering"),
    ("wandering", "loitering"),
    ("waiting", "loitering"),
    ("unloading", "unloading"),
    ("loading", "unloading"),
    ("walking", "walking"),
    ("strolling", "walking"),
    ("crossing", "walking"),
    ("running", "running"),
    ("sprinting", "running"),
    ("fleeing", "running"),
    ("jogging", "running"),
    ("parked", "parked"),
    ("stationary", "parked"),
    ("idling", "parked"),
    ("stopped", "parked"),
    ("entering", "entering"),
    ("arriving", "entering"),
    ("approaching", "entering"),
    ("exiting", "exiting"),
    ("leaving", "exiting"),
    ("departing", "exiting"),
    ("passing", "passing"),
    ("driving", "passing"),
    ("riding", "passing"),
    ("moving", "passing"),
    ("turning", "passing"),
)

_CLAUSE_SPLIT_RE = re.compile(r"\s*(?:,|;|\.|!|\?|\bwhile\b|\band\b|\bnear\b|\bbeside\b|\bbehind\b|\bnext to\b)\s*", re.IGNORECASE)
_NEGATION_RE = re.compile(r"\b(?:no|not|without|zero|none)\b(?:\s+\w+){0,4}$", re.IGNORECASE)
_CLOTHING_COLOUR_RE = re.compile(
    r"\b(?:in|wearing)\s+(?:a\s+|an\s+)?"
    r"(" + "|".join(re.escape(c) for c in COLOUR_SYNONYMS) + r")"
    r"\s+(?:jacket|coat|shirt|hoodie|sweater|vest|hat|cap|outfit|clothing)\b",
    re.IGNORECASE,
)

# Precompile longest-first object regex so compound phrases take precedence.
_OBJECT_PATTERN = re.compile(
    r"\b(" + "|".join(re.escape(alias) for alias, _ in OBJECT_SYNONYMS) + r")\b",
    re.IGNORECASE,
)
_OBJECT_LOOKUP = {alias.lower(): canonical for alias, canonical in OBJECT_SYNONYMS}

_COLOUR_PATTERN = re.compile(
    r"\b(" + "|".join(re.escape(c) for c in COLOUR_SYNONYMS) + r")\b",
    re.IGNORECASE,
)

_ACTIVITY_PATTERN = re.compile(
    r"\b(" + "|".join(re.escape(alias) for alias, _ in ACTIVITY_SYNONYMS) + r")\b",
    re.IGNORECASE,
)
_ACTIVITY_LOOKUP = {alias.lower(): canonical for alias, canonical in ACTIVITY_SYNONYMS}


@dataclass(frozen=True)
class ObservationRecord:
    """Lightweight temporal record stored in SessionTracker."""

    frame_number: int
    timestamp: datetime
    location: str
    object_type: str
    colour: str
    activity: str
    appearance_signature: str


class FrameAnalyzer:
    """Extracts structured object observations from simulated frame text."""

    def extract_detections(
        self,
        description: Optional[str],
        location: str,
        timestamp: datetime,
    ) -> list[DetectedObject]:
        """Parse a text description into zero or more DetectedObject observations."""
        if not isinstance(description, str) or not description.strip():
            return []

        clean_location = location.strip() if isinstance(location, str) and location.strip() else "unknown"
        detections: list[DetectedObject] = []
        clauses = [c.strip() for c in _CLAUSE_SPLIT_RE.split(description) if c.strip()]

        negated_context = False
        for clause in clauses:
            # Propagate negation across "no X or Y" within the same sentence chunk.
            if re.match(r"^(?:no|without|zero|none)\b", clause, re.IGNORECASE):
                negated_context = True
            elif not re.match(r"^or\b", clause, re.IGNORECASE):
                negated_context = False

            matches = list(_OBJECT_PATTERN.finditer(clause))
            if not matches:
                continue

            for idx, match in enumerate(matches):
                prefix = clause[: match.start()]
                if negated_context or _NEGATION_RE.search(prefix):
                    continue

                raw_noun = match.group(1).lower()
                object_type = _OBJECT_LOOKUP[raw_noun]

                # Local window before this noun (after previous object match, if any)
                prev_end = matches[idx - 1].end() if idx > 0 else 0
                left_window = clause[prev_end : match.start()]
                next_start = matches[idx + 1].start() if idx + 1 < len(matches) else len(clause)
                right_window = clause[match.end() : next_start]

                colour = self._extract_colour(left_window, right_window, object_type)
                activity = self._extract_activity(left_window, right_window)
                signature = f"{colour}_{object_type}"

                detections.append(
                    DetectedObject(
                        object_type=object_type,
                        colour=colour,
                        activity=activity,
                        location=clean_location,
                        timestamp=timestamp,
                        appearance_signature=signature,
                        observation_count=1,
                        is_confirmed_identity=False,
                    )
                )

        return detections

    @staticmethod
    def _extract_colour(left_window: str, right_window: str, object_type: str) -> str:
        # Prefer the colour closest to the left of the object noun (e.g., "a blue truck").
        left_colours = _COLOUR_PATTERN.findall(left_window)
        if left_colours:
            return COLOUR_SYNONYMS[left_colours[-1].lower()]

        if object_type == "person":
            clothing_match = _CLOTHING_COLOUR_RE.search(right_window)
            if clothing_match:
                return COLOUR_SYNONYMS[clothing_match.group(1).lower()]

        return "unknown"

    @staticmethod
    def _extract_activity(left_window: str, right_window: str) -> str:
        # Activities usually follow the noun ("truck passing", "person loitering").
        right_activities = _ACTIVITY_PATTERN.findall(right_window)
        if right_activities:
            return _ACTIVITY_LOOKUP[right_activities[0].lower()]

        left_activities = _ACTIVITY_PATTERN.findall(left_window)
        if left_activities:
            return _ACTIVITY_LOOKUP[left_activities[-1].lower()]

        return "unknown"


class SessionTracker:
    """Maintains temporal context across frames in a monitoring session.

    Important: Grouping by `appearance_signature` only tracks how many times
    objects with matching observed attributes appeared—it never claims that
    multiple sightings are confirmed to be the same physical individual or vehicle.
    """

    def __init__(self, frame_analyzer: Optional[FrameAnalyzer] = None) -> None:
        self.frame_analyzer = frame_analyzer or FrameAnalyzer()
        self._signature_counts: dict[str, int] = {}
        self._history: list[ObservationRecord] = []

    @property
    def total_observations(self) -> int:
        return len(self._history)

    def get_signature_count(self, appearance_signature: str) -> int:
        return self._signature_counts.get(appearance_signature, 0)

    def get_history(
        self,
        appearance_signature: Optional[str] = None,
        location: Optional[str] = None,
        object_type: Optional[str] = None,
    ) -> list[ObservationRecord]:
        """Return chronological observation records optionally filtered by attributes."""
        results = self._history
        if appearance_signature is not None:
            results = [r for r in results if r.appearance_signature == appearance_signature]
        if location is not None:
            results = [r for r in results if r.location == location]
        if object_type is not None:
            results = [r for r in results if r.object_type == object_type]
        return list(results)

    def get_recent_observations(
        self,
        location: str,
        object_type: str,
        reference_time: datetime,
        window_minutes: int,
    ) -> list[ObservationRecord]:
        """Return observations at `location` for `object_type` within `[reference_time - window, reference_time]`."""
        window_start = reference_time - timedelta(minutes=window_minutes)
        return [
            r
            for r in self._history
            if r.location == location
            and r.object_type == object_type
            and window_start <= r.timestamp <= reference_time
        ]

    def process_frame(self, frame: CorrelatedFrame) -> list[DetectedObject]:
        """Extract detections from a CorrelatedFrame and enrich with session counts."""
        raw_detections = self.frame_analyzer.extract_detections(
            description=frame.description,
            location=frame.location,
            timestamp=frame.timestamp,
        )

        enriched: list[DetectedObject] = []
        for det in raw_detections:
            sig = det.appearance_signature
            new_count = self._signature_counts.get(sig, 0) + 1
            self._signature_counts[sig] = new_count

            if new_count == 1:
                note = (
                    f"First observation matching '{sig}'; visual attributes alone "
                    "do not establish a confirmed unique identity."
                )
            else:
                note = (
                    f"Observation #{new_count} matching '{sig}'; similar appearance "
                    "does not confirm this is the same physical entity."
                )

            updated = DetectedObject(
                object_type=det.object_type,
                colour=det.colour,
                activity=det.activity,
                location=det.location,
                timestamp=det.timestamp,
                appearance_signature=sig,
                observation_count=new_count,
                is_confirmed_identity=False,
                identity_note=note,
            )
            enriched.append(updated)

            self._history.append(
                ObservationRecord(
                    frame_number=frame.frame_number,
                    timestamp=frame.timestamp,
                    location=det.location,
                    object_type=det.object_type,
                    colour=det.colour,
                    activity=det.activity,
                    appearance_signature=sig,
                )
            )

        return enriched

    def process_frames(self, frames: Iterable[CorrelatedFrame]) -> list[tuple[CorrelatedFrame, list[DetectedObject]]]:
        """Process an ordered stream of correlated frames."""
        return [(frame, self.process_frame(frame)) for frame in frames]
