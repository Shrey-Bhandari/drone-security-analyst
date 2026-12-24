"""Streamlit dashboard for Drone Security Analyst."""

from __future__ import annotations

from datetime import datetime, timedelta
import os
from pathlib import Path
from typing import Any, Optional

import pandas as pd
import streamlit as st

from src.agent import SecurityAnalystAgent
from src.config import load_rules_config
from src.database import DEFAULT_DB_PATH, DatabaseManager
from src.models import RawFrame
from src.pipeline import MonitoringPipeline
from src.simulator import ZONE_WAYPOINTS, correlate_frames_with_telemetry, generate_telemetry_stream

st.set_page_config(
    page_title="Drone Security Analyst",
    page_icon="🛡️",
    layout="wide",
)


def _get_db_manager() -> DatabaseManager:
    env_path = os.environ.get("DRONE_SECURITY_DB_PATH", "").strip()
    db_path = Path(env_path) if env_path else DEFAULT_DB_PATH
    return DatabaseManager(db_path=db_path)


def _build_timeline_dataframe(
    objects: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
) -> pd.DataFrame:
    rows: list[dict[str, Any]] = []
    for obj in objects:
        colour_prefix = f"{obj['colour']} " if obj.get("colour") and obj["colour"] != "unknown" else ""
        activity_suffix = f" ({obj['activity']})" if obj.get("activity") else ""
        rows.append(
            {
                "timestamp": obj["timestamp"],
                "event_category": "Observation",
                "location": obj["location"],
                "frame_number": obj["frame_number"],
                "severity": "-",
                "details": f"{colour_prefix}{obj['object_type']}{activity_suffix} [sig={obj['appearance_signature']}]",
            }
        )
    for alert in alerts:
        rows.append(
            {
                "timestamp": alert["timestamp"],
                "event_category": "Security Alert",
                "location": alert["location"],
                "frame_number": alert.get("frame_number"),
                "severity": alert["severity"],
                "details": f"{alert['alert_id']} ({alert['alert_type']}): {alert['explanation']}",
            }
        )
    if not rows:
        return pd.DataFrame(
            columns=["timestamp", "event_category", "location", "frame_number", "severity", "details"]
        )
    df = pd.DataFrame(rows)
    return df.sort_values(by=["timestamp", "event_category"], ascending=[True, True]).reset_index(drop=True)


def _run_custom_session(
    db: DatabaseManager,
    session_name: str,
    start_ts: datetime,
    zone_1: str,
    desc_1: str,
    zone_2: str,
    desc_2: str,
    zone_3: str,
    desc_3: str,
) -> tuple[int, bool, int, int]:
    config = load_rules_config()
    entries = [(zone_1, desc_1.strip()), (zone_2, desc_2.strip()), (zone_3, desc_3.strip())]
    valid_entries = [(loc, desc) for loc, desc in entries if desc]
    if not valid_entries:
        raise ValueError("Provide at least one frame description to run a custom session.")

    route = [loc for loc, _ in valid_entries]
    telemetry = generate_telemetry_stream(
        start_time=start_ts,
        route_locations=route,
        interval_seconds=300,
        seed=int(start_ts.timestamp()) % 10000,
    )
    raw_frames = [
        RawFrame(
            frame_number=idx + 1,
            timestamp=start_ts + timedelta(minutes=idx * 5),
            description=desc,
        )
        for idx, (_, desc) in enumerate(valid_entries)
    ]
    correlated = correlate_frames_with_telemetry(
        frames=raw_frames,
        telemetry_records=telemetry,
        max_time_diff_seconds=config.max_telemetry_diff_seconds,
    )
    pipeline = MonitoringPipeline(config=config, db=db)
    processed = pipeline.process_frames(correlated)
    session_id, inserted_new = db.save_session(session_name=session_name, processed_frames=processed)
    alert_count = sum(len(pf.alerts) for pf in processed)
    return session_id, inserted_new, len(processed), alert_count


def main() -> None:
    db = _get_db_manager()
    config = load_rules_config()
    agent = SecurityAnalystAgent(db=db, config=config)

    st.title("Drone Security Analyst")
    st.caption(
        "AI-powered property monitoring prototype — simulated drone telemetry and text-based frame "
        "analysis backed by configurable security rules and SQLite indexing."
    )

    if "sim_status" not in st.session_state:
        st.session_state["sim_status"] = None
    if "analyst_question" not in st.session_state:
        st.session_state["analyst_question"] = "Were there any security alerts?"

    # --- Sidebar: Simulation Controls & Historical Session Selector ---
    with st.sidebar:
        st.header("Simulation Controls")
        if st.button("Run Predefined Patrol", type="primary", width="stretch"):
            try:
                pipeline = MonitoringPipeline(config=config)
                session_id, inserted_new, session_name, processed = pipeline.run_and_persist(db=db)
                alert_count = sum(len(pf.alerts) for pf in processed)
                if inserted_new:
                    st.session_state["sim_status"] = (
                        "success",
                        f"Indexed new session #{session_id} ('{session_name}'): "
                        f"{len(processed)} frames, {alert_count} alerts.",
                    )
                else:
                    st.session_state["sim_status"] = (
                        "info",
                        f"Scenario already indexed as session #{session_id} ('{session_name}'). "
                        "Duplicate insertion prevented.",
                    )
            except Exception as exc:
                st.session_state["sim_status"] = ("error", f"Failed to run patrol scenario: {exc}")

        with st.expander("New Custom Patrol Session", expanded=False):
            st.caption("Adds a new monitoring session without deleting historical records.")
            with st.form("custom_session_form"):
                custom_name = st.text_input("Session Name", value="custom_night_check")
                custom_start_str = st.text_input("Start Timestamp (ISO)", value="2026-12-25T23:10:00")
                zone_choices = list(ZONE_WAYPOINTS.keys())
                z1 = st.selectbox("Frame 1 Zone", zone_choices, index=3)
                d1 = st.text_input("Frame 1 Description", value="A person walking near the shutter door.")
                z2 = st.selectbox("Frame 2 Zone", zone_choices, index=3)
                d2 = st.text_input("Frame 2 Description", value="A person lingering near the fence.")
                z3 = st.selectbox("Frame 3 Zone", zone_choices, index=3)
                d3 = st.text_input("Frame 3 Description", value="A person loitering beside the loading bay.")
                submitted_custom = st.form_submit_button("Run & Save New Session", width="stretch")

            if submitted_custom:
                try:
                    parsed_start = datetime.fromisoformat(custom_start_str.strip())
                    sid, inserted_new, frame_cnt, alert_cnt = _run_custom_session(
                        db=db,
                        session_name=custom_name,
                        start_ts=parsed_start,
                        zone_1=z1,
                        desc_1=d1,
                        zone_2=z2,
                        desc_2=d2,
                        zone_3=z3,
                        desc_3=d3,
                    )
                    if inserted_new:
                        st.session_state["sim_status"] = (
                            "success",
                            f"Saved new session #{sid} ('{custom_name}'): {frame_cnt} frames, {alert_cnt} alerts.",
                        )
                    else:
                        st.session_state["sim_status"] = (
                            "info",
                            f"Identical session already exists as session #{sid}; duplicate skipped.",
                        )
                except Exception as exc:
                    st.session_state["sim_status"] = ("error", f"Custom session error: {exc}")

        if st.session_state["sim_status"] is not None:
            level, msg = st.session_state["sim_status"]
            getattr(st, level)(msg)

        st.divider()
        st.header("Session Scope")
        sessions = db.list_sessions()
        session_options: list[Optional[int]] = [None] + [int(s["id"]) for s in sessions]
        session_labels: dict[Optional[int], str] = {None: "All Historical Sessions"}
        for s in sessions:
            session_labels[int(s["id"])] = f"#{s['id']} — {s['session_name']} ({s['total_frames']} frames)"

        selected_session_id = st.selectbox(
            "Filter Dashboard by Session",
            options=session_options,
            format_func=lambda sid: session_labels.get(sid, str(sid)),
        )

    # --- Load Scope Data ---
    all_sessions = db.list_sessions()
    if not all_sessions:
        st.info(
            "No monitoring sessions are stored in the database yet. "
            "Use **Run Predefined Patrol** in the sidebar to process and index a simulated patrol."
        )
        return

    frames = db.search_frames(session_id=selected_session_id)
    objects = db.search_objects(session_id=selected_session_id)
    alerts = db.search_alerts(session_id=selected_session_id)
    telemetry_rows = db.get_telemetry_records(session_id=selected_session_id)

    # --- Section A: Overview ---
    st.subheader("Overview")
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Monitoring Sessions", len(all_sessions))
    col2.metric("Frames Processed", len(frames))
    col3.metric("Object Observations", len(objects))
    col4.metric("Security Alerts", len(alerts))

    summary_text = agent.generate_summary(session_id=selected_session_id)
    st.info(f"**Monitoring Summary:** {summary_text}")

    latest_session = all_sessions[0]
    st.caption(
        f"Latest stored session: **#{latest_session['id']} ({latest_session['session_name']})** | "
        f"Window: `{latest_session.get('started_at') or 'N/A'}` to `{latest_session.get('ended_at') or 'N/A'}` | "
        f"Indexed at: `{latest_session['created_at']}`"
    )

    tab_alerts, tab_explorer, tab_telemetry, tab_analyst = st.tabs(
        [
            "Security Alerts & Timeline",
            "Frame & Object Explorer",
            "Telemetry Overview",
            "AI Security Analyst (Q&A)",
        ]
    )

    # --- Sections C & D: Security Alerts & Chronological Timeline ---
    with tab_alerts:
        st.subheader("Security Alerts")
        f_col1, f_col2 = st.columns(2)
        sev_filter = f_col1.selectbox("Severity Filter", ["All", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        loc_filter = f_col2.selectbox(
            "Location Filter",
            ["All"] + list(ZONE_WAYPOINTS.keys()),
            key="alert_loc_filter",
        )

        filtered_alerts = db.search_alerts(
            severity=None if sev_filter == "All" else sev_filter,
            location=None if loc_filter == "All" else loc_filter,
            session_id=selected_session_id,
        )

        if filtered_alerts:
            alerts_df = pd.DataFrame(
                [
                    {
                        "Alert ID": a["alert_id"],
                        "Severity": a["severity"],
                        "Alert Type": a["alert_type"],
                        "Timestamp": a["timestamp"],
                        "Location": a["location"],
                        "Frames": ", ".join(str(fid) for fid in a["frame_ids"]),
                        "Explanation": a["explanation"],
                    }
                    for a in filtered_alerts
                ]
            )
            st.dataframe(
                alerts_df,
                width="stretch",
                hide_index=True,
                column_config={
                    "Alert ID": st.column_config.TextColumn("Alert ID", width="small"),
                    "Severity": st.column_config.TextColumn("Severity", width="small"),
                    "Timestamp": st.column_config.TextColumn("Timestamp", width="medium"),
                    "Location": st.column_config.TextColumn("Location", width="small"),
                    "Frames": st.column_config.TextColumn("Frames", width="small"),
                    "Explanation": st.column_config.TextColumn("Explanation", width="large"),
                },
            )

            st.markdown("**Alert Explanations**")
            for a in filtered_alerts:
                st.markdown(
                    f"- **{a['alert_id']} [`{a['severity']}`] {a['location']} ({a['timestamp']})**: {a['explanation']}"
                )

            with st.expander("Inspect Alert Facts vs. Rule Assumptions"):
                for a in filtered_alerts:
                    st.markdown(f"**{a['alert_id']} [{a['severity']}] — {a['location']} ({a['timestamp']})**")
                    st.write("Observed Facts:", "; ".join(a["observed_facts"]) or "None")
                    st.write("Rule Assumptions:", "; ".join(a["rule_assumptions"]) or "None")
        else:
            st.info("No security alerts match the current filters.")

        st.divider()
        st.subheader("Chronological Event Timeline")
        timeline_df = _build_timeline_dataframe(objects, alerts)
        if not timeline_df.empty:
            st.dataframe(timeline_df, width="stretch", hide_index=True)
        else:
            st.info("No object observations or alerts recorded in this scope.")

    # --- Section E: Frame & Object Explorer ---
    with tab_explorer:
        st.subheader("Frame & Object Explorer")
        e1, e2, e3, e4 = st.columns(4)
        obj_filter = e1.selectbox("Object Type", ["All", "person", "car", "truck", "motorcycle"])
        available_colours = sorted(
            {str(o["colour"]) for o in objects if o.get("colour") and o["colour"] != "unknown"}
        )
        colour_filter = e2.selectbox("Colour", ["All"] + available_colours)
        zone_filter = e3.selectbox(
            "Location",
            ["All"] + list(ZONE_WAYPOINTS.keys()) + ["unknown"],
            key="explorer_loc_filter",
        )
        time_filter_col = e4.text_input(
            "Time Range (ISO start..end)",
            value="",
            placeholder="2026-12-24T09:00..2026-12-24T18:00",
            help="Optional ISO range separated by '..', e.g. 2026-12-24T09:00..2026-12-24T18:00",
        )

        start_val: Optional[str] = None
        end_val: Optional[str] = None
        explorer_error: Optional[str] = None
        if time_filter_col.strip():
            parts = [p.strip() for p in time_filter_col.split("..")]
            if len(parts) == 2 and parts[0] and parts[1]:
                start_val, end_val = parts[0], parts[1]
            elif len(parts) == 1 and parts[0]:
                start_val = parts[0]
            else:
                explorer_error = "Use 'START_ISO..END_ISO' (e.g., 2026-12-24T09:00..2026-12-24T18:00)."

        if explorer_error:
            st.warning(explorer_error)
        else:
            try:
                matched_frames = db.search_frames(
                    start_time=start_val,
                    end_time=end_val,
                    location=None if zone_filter == "All" else zone_filter,
                    object_type=None if obj_filter == "All" else obj_filter,
                    colour=None if colour_filter == "All" else colour_filter,
                    session_id=selected_session_id,
                )
                matched_objects = db.search_objects(
                    object_type=None if obj_filter == "All" else obj_filter,
                    colour=None if colour_filter == "All" else colour_filter,
                    location=None if zone_filter == "All" else zone_filter,
                    start_time=start_val,
                    end_time=end_val,
                    session_id=selected_session_id,
                )
            except ValueError as exc:
                st.error(f"Invalid timestamp filter: {exc}")
                matched_frames = []
                matched_objects = []

            st.markdown(f"**Matching Frames ({len(matched_frames)})**")
            if matched_frames:
                frames_df = pd.DataFrame(
                    [
                        {
                            "Frame #": f["frame_number"],
                            "Timestamp": f["timestamp"],
                            "Location": f["location"],
                            "Description": f["description"],
                            "Lat": f["latitude"],
                            "Lon": f["longitude"],
                            "Altitude (m)": f["altitude_m"],
                            "Telemetry Δ (s)": f["telemetry_delta_seconds"],
                        }
                        for f in matched_frames
                    ]
                )
                st.dataframe(frames_df, width="stretch", hide_index=True)
            else:
                st.info("No frames match the selected search filters.")

            st.markdown(f"**Matching Object Observations ({len(matched_objects)})**")
            if matched_objects:
                obs_df = pd.DataFrame(
                    [
                        {
                            "Obs ID": o["id"],
                            "Frame #": o["frame_number"],
                            "Timestamp": o["timestamp"],
                            "Location": o["location"],
                            "Type": o["object_type"],
                            "Colour": o["colour"] or "unknown",
                            "Activity": o["activity"] or "unknown",
                            "Signature": o["appearance_signature"],
                            "Obs Count": o["observation_count"],
                            "Confirmed ID": o["is_confirmed_identity"],
                        }
                        for o in matched_objects
                    ]
                )
                st.dataframe(obs_df, width="stretch", hide_index=True)

    # --- Section F: Telemetry Overview ---
    with tab_telemetry:
        st.subheader("Simulated Drone Telemetry Overview")
        st.caption(
            "All GPS coordinates, altitudes, and timestamps below are simulated telemetry "
            "records correlated to frames by nearest timestamp."
        )
        if telemetry_rows:
            tel_df = pd.DataFrame(telemetry_rows)
            t1, t2, t3 = st.columns(3)
            t1.metric("Telemetry Records", len(tel_df))
            t2.metric("Average Altitude (m)", f"{tel_df['altitude_m'].mean():.1f}")
            deltas = [f["telemetry_delta_seconds"] for f in frames if f["telemetry_delta_seconds"] is not None]
            avg_delta = sum(deltas) / len(deltas) if deltas else 0.0
            t3.metric("Mean Frame-Telemetry Δ (s)", f"{avg_delta:.1f}")

            map_df = tel_df[["latitude", "longitude"]].dropna()
            if not map_df.empty:
                st.map(map_df, size=8, zoom=16)

            st.dataframe(
                tel_df[["timestamp", "location", "latitude", "longitude", "altitude_m"]],
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("No telemetry records stored for the selected session scope.")

    # --- Section G: AI Security Analyst (Q&A) ---
    with tab_analyst:
        st.subheader("AI Security Analyst (Deterministic SQLite Q&A)")
        st.caption(
            "Answers are generated deterministically from indexed SQLite records and separate "
            "Detected Facts from Assumptions / Limitations."
        )

        example_questions = [
            "What objects appeared today?",
            "How many times did the blue truck appear?",
            "Were there any security alerts?",
            "What happened near the main gate?",
            "Show all vehicles detected at night.",
        ]
        def _set_preset_question(text: str) -> None:
            st.session_state["analyst_question"] = text

        for row_start in range(0, len(example_questions), 2):
            pair = example_questions[row_start : row_start + 2]
            btn_cols = st.columns(2)
            for offset, example_q in enumerate(pair):
                idx = row_start + offset
                btn_cols[offset].button(
                    example_q,
                    key=f"preset_q_{idx}",
                    width="stretch",
                    on_click=_set_preset_question,
                    args=(example_q,),
                )

        question_input = st.text_input(
            "Ask a security monitoring question",
            key="analyst_question",
        )
        if st.button("Ask Analyst", type="primary") or question_input.strip():
            response = agent.answer(question_input, session_id=selected_session_id)
            st.success(response.answer)

            fact_col, assumption_col = st.columns(2)
            with fact_col:
                st.markdown("**Detected Facts**")
                if response.detected_facts:
                    for fact in response.detected_facts:
                        st.markdown(f"- {fact}")
                else:
                    st.write("None.")
            with assumption_col:
                st.markdown("**Assumptions / Limitations**")
                if response.assumptions:
                    for item in response.assumptions:
                        st.markdown(f"- {item}")
                else:
                    st.write("None.")


if __name__ == "__main__":
    main()
