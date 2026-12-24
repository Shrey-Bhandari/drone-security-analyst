"""Deterministic SQLite-backed Security Analyst Q&A and monitoring summary."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
import re
from typing import Any, Optional

from src.analyzer import COLOUR_SYNONYMS, OBJECT_SYNONYMS
from src.config import load_rules_config
from src.database import DatabaseManager
from src.models import AgentResponse, SecurityRulesConfig
from src.rules import SecurityRuleEngine

_SQL_INJECTION_RE = re.compile(
    r"(?:--|;\s*(?:drop|delete|update|insert|alter|truncate)\b|\bunion\s+select\b)",
    re.IGNORECASE,
)

_LOCATION_ALIASES: tuple[tuple[str, str], ...] = (
    ("main gate", "main_gate"),
    ("main_gate", "main_gate"),
    ("front gate", "main_gate"),
    ("parking area", "parking_area"),
    ("parking_area", "parking_area"),
    ("parking lot", "parking_area"),
    ("warehouse", "warehouse"),
    ("garage", "garage"),
)

_SEVERITY_PATTERN = re.compile(r"\b(critical|high|medium|low)\b", re.IGNORECASE)
_ISO_DT_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?)\b")
_CLOCK_RANGE_RE = re.compile(
    r"\b(?:between|from)\s+(\d{1,2}:\d{2}(?::\d{2})?)\s+(?:and|to|-)\s+(\d{1,2}:\d{2}(?::\d{2})?)\b",
    re.IGNORECASE,
)
_BAD_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
_BAD_CLOCK_RE = re.compile(r"\b(\d{1,2}:\d{2}(?::\d{2})?)\b")


@dataclass(frozen=True)
class QueryPlan:
    """Structured query parameters extracted deterministically from a question."""

    intent: str  # objects | count | alerts | location_events | summary | ambiguous | unsupported
    object_types: tuple[str, ...] = ()
    colour: Optional[str] = None
    location: Optional[str] = None
    severity: Optional[str] = None
    time_of_day: Optional[str] = None  # "night" | "day" | None
    today_only: bool = False
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    parse_error: Optional[str] = None
    ambiguity_reason: Optional[str] = None


class SecurityAnalystAgent:
    """Answers security questions strictly from SQLite records without an LLM.

    Modular design: `parse_question()` produces a structured `QueryPlan` and
    `execute_plan()` queries `DatabaseManager` via parameterized SQL, making it
    straightforward to swap or augment the parser with an LLM router later.
    """

    def __init__(
        self,
        db: DatabaseManager,
        config: Optional[SecurityRulesConfig] = None,
    ) -> None:
        self.db = db
        self.config = config or load_rules_config()
        self._rule_engine = SecurityRuleEngine(self.config)
        self._object_pattern = re.compile(
            r"\b(" + "|".join(re.escape(a) for a, _ in OBJECT_SYNONYMS) + r")\b",
            re.IGNORECASE,
        )
        self._object_lookup = {a.lower(): c for a, c in OBJECT_SYNONYMS}
        self._colour_pattern = re.compile(
            r"\b(" + "|".join(re.escape(c) for c in COLOUR_SYNONYMS) + r")\b",
            re.IGNORECASE,
        )

    def answer(
        self,
        question: str,
        session_id: Optional[int] = None,
        reference_date: Optional[date] = None,
    ) -> AgentResponse:
        """Parse a natural-language question, query SQLite, and return Facts vs Assumptions."""
        clean_q = question.strip() if isinstance(question, str) else ""
        if not clean_q:
            return AgentResponse(
                question=str(question or ""),
                answer="Please enter a specific monitoring question (for example, 'Were there any security alerts?').",
                detected_facts=[],
                assumptions=["No query could be executed because the input question was empty."],
            )

        if _SQL_INJECTION_RE.search(clean_q):
            return AgentResponse(
                question=clean_q,
                answer="Unsupported or unsafe query syntax detected. Please ask a plain-English security monitoring question.",
                detected_facts=[],
                assumptions=[
                    "All database lookups use parameterized SQL queries; raw SQL syntax is never executed."
                ],
            )

        # Check empty database before running domain queries
        sessions = self.db.list_sessions()
        if not sessions:
            return AgentResponse(
                question=clean_q,
                answer="No monitoring data is currently stored in the database. Run a monitoring session first.",
                detected_facts=["Database contains 0 monitoring sessions and 0 frames."],
                assumptions=["Cannot answer activity or alert questions until at least one session is indexed."],
            )

        active_session = (
            self.db.get_session(session_id)
            if session_id is not None
            else sessions[0]
        )
        if active_session is None:
            return AgentResponse(
                question=clean_q,
                answer=f"Session ID {session_id} was not found in the database.",
                detected_facts=[f"No session record exists with id={session_id}."],
                assumptions=["Verify the selected session ID."],
            )

        default_ref_date = reference_date or self._infer_session_date(active_session)
        plan = self.parse_question(clean_q, default_date=default_ref_date)
        return self.execute_plan(clean_q, plan, session_id=session_id, reference_date=default_ref_date)

    def _infer_session_date(self, session_row: dict[str, Any]) -> date:
        started = session_row.get("started_at")
        if isinstance(started, str) and started:
            return datetime.fromisoformat(started).date()
        return datetime.now().date()

    def parse_question(self, question: str, default_date: date) -> QueryPlan:
        """Deterministically extract intent and SQL filter parameters from text."""
        lower = question.lower().strip()

        # Summary intent
        if re.search(r"\b(summary|summarize|overview)\b", lower):
            return QueryPlan(intent="summary")

        # Extract time range / invalid date checks
        start_dt, end_dt, time_err = self._extract_time_range(question, default_date)
        if time_err is not None:
            return QueryPlan(intent="unsupported", parse_error=time_err)

        # Extract structured attributes
        location = self._extract_location(lower)
        colour = self._extract_colour(lower)
        object_types = self._extract_object_types(lower)
        severity = self._extract_severity(lower)

        time_of_day: Optional[str] = None
        if re.search(r"\b(night|nighttime|after hours|at night)\b", lower):
            time_of_day = "night"
        elif re.search(r"\b(day|daytime|during the day)\b", lower):
            time_of_day = "day"

        today_only = bool(re.search(r"\btoday\b", lower))

        # Determine primary intent
        is_count = bool(re.search(r"\b(how many|count|number of|times did)\b", lower))
        is_alert_query = bool(
            re.search(r"\b(alert|alerts|incident|incidents|suspicious|loitering|warning|warnings)\b", lower)
        ) or (severity is not None)
        is_location_query = bool(
            re.search(r"\b(what happened|activity|events?)\b", lower)
        ) and location is not None
        is_object_query = bool(
            object_types
            or colour
            or re.search(r"\b(object|objects|detected|appeared|show|list|were any|find)\b", lower)
        )

        # Detect ambiguous queries (e.g. "what happened?", "how many?", "show me")
        if is_count and not (object_types or colour or is_alert_query or location):
            return QueryPlan(
                intent="ambiguous",
                ambiguity_reason="The count question does not specify what to count (e.g., object type, colour, or alerts).",
            )
        if re.match(r"^(what happened|tell me more|anything else|check it|show that)\b", lower) and not (
            location or object_types or colour or is_alert_query or start_dt or time_of_day or today_only
        ):
            return QueryPlan(
                intent="ambiguous",
                ambiguity_reason="Missing monitoring location, object type, alert context, or time range.",
            )

        # Detect out-of-domain / unsupported questions
        domain_terms = bool(
            object_types
            or colour
            or location
            or severity
            or is_alert_query
            or is_count
            or is_object_query
            or start_dt is not None
            or time_of_day is not None
            or today_only
        )
        if not domain_terms:
            return QueryPlan(intent="unsupported")

        if is_alert_query and not is_count:
            intent = "alerts"
        elif is_count:
            intent = "count"
        elif is_location_query and not object_types and not colour:
            intent = "location_events"
        elif is_alert_query:
            intent = "alerts"
        else:
            intent = "objects"

        return QueryPlan(
            intent=intent,
            object_types=object_types,
            colour=colour,
            location=location,
            severity=severity,
            time_of_day=time_of_day,
            today_only=today_only,
            start_time=start_dt,
            end_time=end_dt,
        )

    def _extract_location(self, lower: str) -> Optional[str]:
        for alias, canonical in _LOCATION_ALIASES:
            if re.search(r"\b" + re.escape(alias) + r"\b", lower):
                return canonical
        return None

    def _extract_colour(self, lower: str) -> Optional[str]:
        match = self._colour_pattern.search(lower)
        if match:
            return COLOUR_SYNONYMS[match.group(1).lower()]
        return None

    def _extract_object_types(self, lower: str) -> tuple[str, ...]:
        if re.search(r"\bvehicles?\b", lower):
            return tuple(self.config.vehicle_types)
        found: list[str] = []
        for match in self._object_pattern.finditer(lower):
            canonical = self._object_lookup[match.group(1).lower()]
            if canonical not in found:
                found.append(canonical)
        return tuple(found)

    def _extract_severity(self, lower: str) -> Optional[str]:
        if not re.search(r"\b(alert|alerts|incident|incidents|severity)\b", lower):
            return None
        match = _SEVERITY_PATTERN.search(lower)
        return match.group(1).upper() if match else None

    def _extract_time_range(
        self, question: str, default_date: date
    ) -> tuple[Optional[datetime], Optional[datetime], Optional[str]]:
        iso_matches = _ISO_DT_RE.findall(question)
        if len(iso_matches) >= 2:
            try:
                start_dt = self._parse_flexible_iso(iso_matches[0], is_end=False)
                end_dt = self._parse_flexible_iso(iso_matches[1], is_end=True)
            except ValueError as exc:
                return None, None, f"Invalid date or time in range: {exc}"
            if start_dt > end_dt:
                return None, None, "Invalid time range: start time must be earlier than end time."
            return start_dt, end_dt, None

        # Catch malformed date strings like 2026-13-45
        for raw_date in _BAD_DATE_RE.findall(question):
            try:
                datetime.strptime(raw_date, "%Y-%m-%d")
            except ValueError:
                return None, None, f"Invalid calendar date '{raw_date}'."

        clock_match = _CLOCK_RANGE_RE.search(question)
        if clock_match:
            try:
                t1 = self._parse_clock(clock_match.group(1))
                t2 = self._parse_clock(clock_match.group(2))
            except ValueError as exc:
                return None, None, f"Invalid clock time in range: {exc}"
            start_dt = datetime.combine(default_date, t1)
            end_dt = datetime.combine(default_date, t2)
            if end_dt < start_dt:
                end_dt += timedelta(days=1)
            return start_dt, end_dt, None

        # Catch malformed clock times like 25:99
        for raw_clock in _BAD_CLOCK_RE.findall(question):
            try:
                self._parse_clock(raw_clock)
            except ValueError:
                return None, None, f"Invalid clock time '{raw_clock}'."

        if len(iso_matches) == 1:
            try:
                day = datetime.strptime(iso_matches[0][:10], "%Y-%m-%d").date()
            except ValueError:
                return None, None, f"Invalid date '{iso_matches[0]}'."
            return (
                datetime.combine(day, time(0, 0, 0)),
                datetime.combine(day, time(23, 59, 59)),
                None,
            )

        return None, None, None

    @staticmethod
    def _parse_flexible_iso(raw: str, is_end: bool) -> datetime:
        cleaned = raw.strip().replace(" ", "T")
        if len(cleaned) == 10:
            parsed_date = datetime.strptime(cleaned, "%Y-%m-%d").date()
            return datetime.combine(parsed_date, time(23, 59, 59) if is_end else time(0, 0, 0))
        return datetime.fromisoformat(cleaned)

    @staticmethod
    def _parse_clock(raw: str) -> time:
        fmt = "%H:%M:%S" if raw.count(":") == 2 else "%H:%M"
        return datetime.strptime(raw, fmt).time()

    def execute_plan(
        self,
        question: str,
        plan: QueryPlan,
        session_id: Optional[int] = None,
        reference_date: Optional[date] = None,
    ) -> AgentResponse:
        """Execute a structured QueryPlan against SQLite and build a grounded AgentResponse."""
        if plan.parse_error:
            return AgentResponse(
                question=question,
                answer=f"Could not parse the requested date or time range: {plan.parse_error}",
                detected_facts=[],
                assumptions=["Expected ISO dates (YYYY-MM-DD) or 24-hour times (HH:MM)."],
            )

        if plan.intent == "ambiguous":
            return AgentResponse(
                question=question,
                answer=(
                    f"Your question is ambiguous: {plan.ambiguity_reason} "
                    "Please specify an object type, colour, location (main_gate, parking_area, garage, warehouse), or time range."
                ),
                detected_facts=[],
                assumptions=["No database query was run because the target filter was unspecified."],
            )

        if plan.intent == "unsupported":
            return AgentResponse(
                question=question,
                answer=(
                    "I can only answer property-monitoring questions backed by the drone SQLite database "
                    "(objects, vehicles, people, locations, timeframes, alerts, and session summaries)."
                ),
                detected_facts=[],
                assumptions=["Question did not match supported security-monitoring filters or entities."],
            )

        if plan.intent == "summary":
            summary_text = self.generate_summary(session_id=session_id)
            frames = self.db.search_frames(session_id=session_id)
            alerts = self.db.search_alerts(session_id=session_id)
            objs = self.db.search_objects(session_id=session_id)
            return AgentResponse(
                question=question,
                answer=summary_text,
                detected_facts=[
                    f"Indexed frames: {len(frames)}.",
                    f"Object observations: {len(objs)}.",
                    f"Security alerts: {len(alerts)}.",
                ],
                assumptions=[
                    "Summary aggregates stored observations and rule-generated alerts without inferring intent or unique identities."
                ],
            )

        start_time = plan.start_time
        end_time = plan.end_time
        assumptions: list[str] = []

        if plan.today_only and start_time is None and reference_date is not None:
            start_time = datetime.combine(reference_date, time(0, 0, 0))
            end_time = datetime.combine(reference_date, time(23, 59, 59))
            assumptions.append(
                f"Interpreted 'today' as {reference_date.isoformat()} (00:00:00–23:59:59); "
                "frames outside that calendar date are excluded."
            )

        if plan.intent == "alerts":
            return self._answer_alerts(question, plan, start_time, end_time, session_id, assumptions)

        if plan.intent == "location_events":
            return self._answer_location_events(question, plan, start_time, end_time, session_id, assumptions)

        return self._answer_objects_or_count(question, plan, start_time, end_time, session_id, assumptions)

    def _filter_time_of_day(
        self, rows: list[dict[str, Any]], time_of_day: Optional[str]
    ) -> list[dict[str, Any]]:
        if time_of_day is None:
            return rows
        want_night = time_of_day == "night"
        filtered: list[dict[str, Any]] = []
        for row in rows:
            ts = datetime.fromisoformat(row["timestamp"])
            if self._rule_engine.is_nighttime(ts) == want_night:
                filtered.append(row)
        return filtered

    def _query_matching_objects(
        self,
        plan: QueryPlan,
        start_time: Optional[datetime],
        end_time: Optional[datetime],
        session_id: Optional[int],
    ) -> list[dict[str, Any]]:
        if not plan.object_types:
            rows = self.db.search_objects(
                colour=plan.colour,
                location=plan.location,
                start_time=start_time,
                end_time=end_time,
                session_id=session_id,
            )
        else:
            rows = []
            for obj_type in plan.object_types:
                rows.extend(
                    self.db.search_objects(
                        object_type=obj_type,
                        colour=plan.colour,
                        location=plan.location,
                        start_time=start_time,
                        end_time=end_time,
                        session_id=session_id,
                    )
                )
            rows.sort(key=lambda r: (r["timestamp"], r["frame_number"], r["id"]))

        return self._filter_time_of_day(rows, plan.time_of_day)

    def _answer_objects_or_count(
        self,
        question: str,
        plan: QueryPlan,
        start_time: Optional[datetime],
        end_time: Optional[datetime],
        session_id: Optional[int],
        assumptions: list[str],
    ) -> AgentResponse:
        rows = self._query_matching_objects(plan, start_time, end_time, session_id)

        if plan.time_of_day == "night":
            assumptions.append(
                f"Nighttime window defined by rules.yaml as "
                f"{self.config.night_start_hour:02d}:00–{self.config.night_end_hour:02d}:00."
            )

        if not rows:
            return AgentResponse(
                question=question,
                answer="No matching object observations were found in the database for those filters.",
                detected_facts=["0 matching object observation rows returned from SQLite."],
                assumptions=assumptions
                + ["Absence of detections means no matching objects were described in indexed frames."],
            )

        facts = [
            f"Frame {r['frame_number']} at {r['timestamp']} ({r['location']}): "
            f"{(r['colour'] + ' ') if r['colour'] and r['colour'] != 'unknown' else ''}"
            f"{r['object_type']} (activity={r['activity'] or 'unknown'}, "
            f"signature={r['appearance_signature']})."
            for r in rows
        ]

        sig_counts = Counter(r["appearance_signature"] for r in rows)
        type_counts = Counter(r["object_type"] for r in rows)

        if plan.intent == "count":
            target_label = " ".join(
                part for part in (plan.colour, "/".join(plan.object_types) if plan.object_types else None) if part
            ) or "matching object"
            locations = ", ".join(dict.fromkeys(r["location"] for r in rows))
            answer = (
                f"Observed {len(rows)} '{target_label}' sighting(s) across {locations} "
                f"(observation count, not confirmed unique physical entities)."
            )
            assumptions.append(
                "Count reflects total frame-level observations matching the visual attributes; "
                "without license-plate or Re-ID data, repeated sightings are not confirmed to be the same physical object."
            )
        else:
            breakdown = ", ".join(f"{obj}: {cnt}" for obj, cnt in type_counts.items())
            sig_summary = ", ".join(f"{sig} ({cnt})" for sig, cnt in sig_counts.items())
            answer = (
                f"Found {len(rows)} object observation(s) ({breakdown}). "
                f"Observed signatures: {sig_summary}."
            )
            assumptions.append(
                "Object counts represent frame-level observations grouped by visual signature, "
                "not confirmed unique physical individuals or vehicles."
            )

        return AgentResponse(
            question=question,
            answer=answer,
            detected_facts=facts,
            assumptions=assumptions,
        )

    def _answer_alerts(
        self,
        question: str,
        plan: QueryPlan,
        start_time: Optional[datetime],
        end_time: Optional[datetime],
        session_id: Optional[int],
        assumptions: list[str],
    ) -> AgentResponse:
        alerts = self.db.search_alerts(
            severity=plan.severity,
            location=plan.location,
            start_time=start_time,
            end_time=end_time,
            session_id=session_id,
        )
        alerts = self._filter_time_of_day(alerts, plan.time_of_day)

        if not alerts:
            return AgentResponse(
                question=question,
                answer="No security alerts matched the requested filters.",
                detected_facts=["0 matching alert rows returned from SQLite."],
                assumptions=assumptions
                + ["Alerts only reflect configured rules in rules.yaml; normal activity is intentionally suppressed."],
            )

        sev_counts = Counter(a["severity"] for a in alerts)
        sev_text = ", ".join(f"{cnt} {sev}" for sev, cnt in sev_counts.items())
        facts = [
            f"{a['alert_id']} [{a['severity']}] {a['alert_type']} at {a['location']} "
            f"({a['timestamp']}, frames {a['frame_ids']}): {a['explanation']}"
            for a in alerts
        ]
        assumptions.append(
            "Alerts are generated from configurable thresholds and time/zone policies; "
            "they do not assert malicious intent or confirmed unique identities."
        )
        return AgentResponse(
            question=question,
            answer=f"Yes, {len(alerts)} security alert(s) were recorded ({sev_text}).",
            detected_facts=facts,
            assumptions=assumptions,
        )

    def _answer_location_events(
        self,
        question: str,
        plan: QueryPlan,
        start_time: Optional[datetime],
        end_time: Optional[datetime],
        session_id: Optional[int],
        assumptions: list[str],
    ) -> AgentResponse:
        frames = self.db.search_frames(
            location=plan.location,
            start_time=start_time,
            end_time=end_time,
            session_id=session_id,
        )
        objs = self.db.search_objects(
            location=plan.location,
            start_time=start_time,
            end_time=end_time,
            session_id=session_id,
        )
        alerts = self.db.search_alerts(
            location=plan.location,
            start_time=start_time,
            end_time=end_time,
            session_id=session_id,
        )

        frames = self._filter_time_of_day(frames, plan.time_of_day)
        objs = self._filter_time_of_day(objs, plan.time_of_day)
        alerts = self._filter_time_of_day(alerts, plan.time_of_day)

        if not frames and not objs and not alerts:
            return AgentResponse(
                question=question,
                answer=f"No activity or frames were recorded near '{plan.location}'.",
                detected_facts=[f"0 frames, 0 observations, and 0 alerts found for location '{plan.location}'."],
                assumptions=assumptions,
            )

        facts = [
            f"Frame {f['frame_number']} ({f['timestamp']}): {f['description']}"
            for f in frames
        ]
        for a in alerts:
            facts.append(f"Alert {a['alert_id']} [{a['severity']}] ({a['timestamp']}): {a['explanation']}")

        assumptions.append(
            "Location assignment depends on nearest-timestamp telemetry correlation; "
            "repeated visual signatures at this zone are not confirmed unique entities."
        )
        answer = (
            f"Near {plan.location}, {len(frames)} frame(s), {len(objs)} object observation(s), "
            f"and {len(alerts)} security alert(s) were recorded."
        )
        return AgentResponse(
            question=question,
            answer=answer,
            detected_facts=facts,
            assumptions=assumptions,
        )

    def generate_summary(self, session_id: Optional[int] = None) -> str:
        """Generate a factual one-sentence summary strictly from stored SQLite records."""
        sessions = self.db.list_sessions()
        if not sessions:
            return "No monitoring sessions or frame records are currently stored in the database."

        frames = self.db.search_frames(session_id=session_id)
        if not frames:
            return "No processed frames were found for the selected monitoring scope."

        objs = self.db.search_objects(session_id=session_id)
        alerts = self.db.search_alerts(session_id=session_id)

        locations = sorted({f["location"] for f in frames if f["location"] and f["location"] != "unknown"})
        start_ts = frames[0]["timestamp"]
        end_ts = frames[-1]["timestamp"]

        if alerts:
            sev_counts = Counter(a["severity"] for a in alerts)
            sev_summary = ", ".join(
                f"{sev_counts[s]} {s}"
                for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
                if sev_counts[s] > 0
            )
            alert_types = ", ".join(sorted({a["alert_type"].replace("_", " ") for a in alerts}))
            alert_clause = f"and {len(alerts)} security alerts ({sev_summary}: {alert_types})"
        else:
            alert_clause = "and 0 security alerts"

        zone_count = len(locations)
        return (
            f"Across {len(frames)} processed frames ({start_ts} to {end_ts}) covering {zone_count} monitoring zone(s), "
            f"{len(objs)} object observations {alert_clause} were recorded."
        )

    @staticmethod
    def format_response(response: AgentResponse) -> str:
        """Render an AgentResponse with explicit Detected Facts and Assumptions sections."""
        lines = [f"Answer: {response.answer}", "", "Detected Facts:"]
        if response.detected_facts:
            lines.extend(f"- {fact}" for fact in response.detected_facts)
        else:
            lines.append("- None.")

        lines.extend(["", "Assumptions / Limitations:"])
        if response.assumptions:
            lines.extend(f"- {item}" for item in response.assumptions)
        else:
            lines.append("- None.")
        return "\n".join(lines)
