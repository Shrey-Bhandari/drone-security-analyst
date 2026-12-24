"""Tests for Milestone 5: deterministic SQLite-backed SecurityAnalystAgent and summaries."""

from datetime import date, datetime
from pathlib import Path

from src.agent import SecurityAnalystAgent
from src.database import DatabaseManager
from src.models import CorrelatedFrame, TelemetryRecord
from src.pipeline import MonitoringPipeline


def _setup_populated_agent(tmp_path: Path) -> tuple[SecurityAnalystAgent, DatabaseManager, int]:
    db = DatabaseManager(tmp_path / "agent_test.db")
    pipeline = MonitoringPipeline()
    session_id, _, _, _ = pipeline.run_and_persist(db=db)
    agent = SecurityAnalystAgent(db=db)
    return agent, db, session_id


def test_required_question_what_objects_appeared_today(tmp_path: Path) -> None:
    agent, _, sid = _setup_populated_agent(tmp_path)
    resp = agent.answer(
        "What objects appeared today?",
        session_id=sid,
        reference_date=date(2026, 12, 24),
    )

    # Frames 1..12 on 2026-12-24 have 14 object observations (Frame 13 is 2026-12-25)
    assert "14 object observation(s)" in resp.answer
    assert len(resp.detected_facts) == 14
    assert any("2026-12-24" in a for a in resp.assumptions)
    assert any("not confirmed unique" in a.lower() for a in resp.assumptions)


def test_required_question_blue_truck_count_distinguishes_observations_from_identity(
    tmp_path: Path,
) -> None:
    agent, _, sid = _setup_populated_agent(tmp_path)
    resp = agent.answer("How many times did the blue truck appear?", session_id=sid)

    assert "3" in resp.answer
    assert "observation count" in resp.answer.lower()
    assert len(resp.detected_facts) == 3
    assert any("not confirmed" in a.lower() or "does not confirm" in a.lower() for a in resp.assumptions)


def test_required_question_security_alerts(tmp_path: Path) -> None:
    agent, _, sid = _setup_populated_agent(tmp_path)
    resp = agent.answer("Were there any security alerts?", session_id=sid)

    assert "5 security alert(s)" in resp.answer
    assert len(resp.detected_facts) == 5
    assert any("ALT-0004" in f and "CRITICAL" in f for f in resp.detected_facts)
    assert any("malicious intent" in a.lower() for a in resp.assumptions)


def test_required_question_what_happened_near_main_gate(tmp_path: Path) -> None:
    agent, _, sid = _setup_populated_agent(tmp_path)
    resp = agent.answer("What happened near the main gate?", session_id=sid)

    assert "main_gate" in resp.answer
    assert "5 frame(s)" in resp.answer
    assert "4 object observation(s)" in resp.answer
    assert "1 security alert(s)" in resp.answer
    assert len(resp.detected_facts) == 6  # 5 frames + 1 alert


def test_warehouse_people_and_nighttime_vehicles_queries(tmp_path: Path) -> None:
    agent, _, sid = _setup_populated_agent(tmp_path)

    people_wh = agent.answer("Were any people detected near the warehouse?", session_id=sid)
    assert "4 object observation(s)" in people_wh.answer
    assert all("warehouse" in f and "person" in f for f in people_wh.detected_facts)

    night_vehicles = agent.answer("Show all vehicles detected at night.", session_id=sid)
    # Frame 9: blue truck (22:35), Frame 13: black car (00:40) -> 2 nighttime vehicles
    assert "2 object observation(s)" in night_vehicles.answer
    assert any("blue truck" in f for f in night_vehicles.detected_facts)
    assert any("black car" in f for f in night_vehicles.detected_facts)


def test_flexible_attribute_severity_and_time_range_queries(tmp_path: Path) -> None:
    agent, _, sid = _setup_populated_agent(tmp_path)

    # Combined colour + object + location
    silver_parking = agent.answer("Show silver cars in the parking area", session_id=sid)
    assert "3 object observation(s)" in silver_parking.answer
    assert all("parking_area" in f and "silver car" in f for f in silver_parking.detected_facts)

    # Severity filter
    critical_only = agent.answer("Were there any CRITICAL alerts at the warehouse?", session_id=sid)
    assert "1 security alert(s)" in critical_only.answer
    assert "ALT-0004" in critical_only.detected_facts[0]

    # Explicit ISO time range for incidents
    incidents_iso = agent.answer(
        "What security incidents occurred between 2026-12-24T23:00:00 and 2026-12-25T01:00:00?",
        session_id=sid,
    )
    assert "3 security alert(s)" in incidents_iso.answer

    # Clock time range
    morning_objs = agent.answer("Show objects between 09:00 and 10:30", session_id=sid)
    assert "4 object observation(s)" in morning_objs.answer


def test_empty_database_and_no_match_responses(tmp_path: Path) -> None:
    empty_db = DatabaseManager(tmp_path / "empty.db")
    empty_agent = SecurityAnalystAgent(db=empty_db)

    resp = empty_agent.answer("Were there any security alerts?")
    assert "no monitoring data" in resp.answer.lower()
    assert "0 monitoring sessions" in resp.detected_facts[0].lower()
    assert "no monitoring sessions" in empty_agent.generate_summary().lower()

    # Populated DB with a valid filter that matches zero records
    agent, _, sid = _setup_populated_agent(tmp_path)
    no_match = agent.answer("How many green motorcycles appeared in the garage?", session_id=sid)
    assert "no matching object observations" in no_match.answer.lower()


def test_ambiguous_unsupported_and_invalid_date_questions(tmp_path: Path) -> None:
    agent, _, sid = _setup_populated_agent(tmp_path)

    ambiguous_q = agent.answer("What happened?", session_id=sid)
    assert "ambiguous" in ambiguous_q.answer.lower()

    ambiguous_count = agent.answer("How many?", session_id=sid)
    assert "ambiguous" in ambiguous_count.answer.lower()

    unsupported = agent.answer("What is the weather forecast for tomorrow?", session_id=sid)
    assert "only answer property-monitoring questions" in unsupported.answer.lower()

    bad_date = agent.answer("What objects appeared on 2026-13-45?", session_id=sid)
    assert "could not parse" in bad_date.answer.lower()

    bad_clock = agent.answer("Show alerts between 25:99 and 26:10", session_id=sid)
    assert "could not parse" in bad_clock.answer.lower()


def test_sql_injection_attempts_are_harmless(tmp_path: Path) -> None:
    agent, db, sid = _setup_populated_agent(tmp_path)

    inj1 = agent.answer("'; DROP TABLE frames; --", session_id=sid)
    assert "unsupported or unsafe" in inj1.answer.lower()

    inj2 = agent.answer("Show blue' OR '1'='1 trucks", session_id=sid)
    assert isinstance(inj2.answer, str)

    # Confirm all 14 frames are still intact in SQLite
    assert len(db.search_frames(session_id=sid)) == 14


def test_monitoring_summary_is_single_accurate_sentence(tmp_path: Path) -> None:
    agent, _, sid = _setup_populated_agent(tmp_path)
    summary = agent.generate_summary(session_id=sid)

    assert summary.endswith(".")
    # Single sentence (no sentence-ending period followed by whitespace)
    assert ". " not in summary[:-1]
    assert "14 processed frames" in summary
    assert "4 monitoring zone(s)" in summary
    assert "15 object observations" in summary
    assert "5 security alerts" in summary
    assert "1 CRITICAL" in summary

    # Zero-alert session summary
    db_quiet = DatabaseManager(tmp_path / "quiet.db")
    quiet_pipeline = MonitoringPipeline()
    t0 = datetime(2026, 12, 24, 12, 0, 0)
    pf = quiet_pipeline.process_frame(
        CorrelatedFrame(
            frame_number=1,
            timestamp=t0,
            description="A silver car parked.",
            telemetry=TelemetryRecord(t0, 18.52, 73.85, 25.0, "parking_area"),
            telemetry_delta_seconds=0.0,
        )
    )
    quiet_sid, _ = db_quiet.save_session("quiet_run", [pf])
    quiet_summary = SecurityAnalystAgent(db_quiet).generate_summary(session_id=quiet_sid)
    assert "0 security alerts" in quiet_summary


def test_facts_vs_assumptions_formatting(tmp_path: Path) -> None:
    agent, _, sid = _setup_populated_agent(tmp_path)
    resp = agent.answer("How many times did the blue truck appear?", session_id=sid)
    rendered = SecurityAnalystAgent.format_response(resp)

    assert "Answer:" in rendered
    assert "Detected Facts:" in rendered
    assert "Assumptions / Limitations:" in rendered
