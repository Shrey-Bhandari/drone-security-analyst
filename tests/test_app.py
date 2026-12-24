"""End-to-end Streamlit AppTest suite verifying clean DB workflow and dashboard controls."""

from pathlib import Path

from streamlit.testing.v1 import AppTest

from src.database import DatabaseManager

APP_PATH = str(Path(__file__).resolve().parent.parent / "app.py")


def test_dashboard_clean_db_workflow_and_controls(monkeypatch, tmp_path: Path) -> None:
    test_db_path = tmp_path / "clean_dashboard.db"
    monkeypatch.setenv("DRONE_SECURITY_DB_PATH", str(test_db_path))

    # 1. Clean database empty state
    at = AppTest.from_file(APP_PATH, default_timeout=30)
    at.run()
    assert not at.exception
    assert any("No monitoring sessions" in info.value for info in at.info)

    # 2. Run Predefined Patrol from sidebar button
    run_btn = next(b for b in at.sidebar.button if b.label == "Run Predefined Patrol")
    run_btn.click().run()
    assert not at.exception
    assert [m.value for m in at.metric[:4]] == ["1", "14", "15", "5"]
    assert any("Indexed new session #1" in s.value for s in at.sidebar.success)

    # 3. Click again -> duplicate prevention must trigger, counts stay unchanged
    run_btn = next(b for b in at.sidebar.button if b.label == "Run Predefined Patrol")
    run_btn.click().run()
    assert not at.exception
    assert [m.value for m in at.metric[:4]] == ["1", "14", "15", "5"]
    assert any("Duplicate insertion prevented" in i.value for i in at.sidebar.info)

    # 4. Submit Custom Patrol Session -> adds session #2 without deleting session #1
    submit_btn = next(b for b in at.sidebar.button if b.label == "Run & Save New Session")
    submit_btn.click().run()
    assert not at.exception
    assert [m.value for m in at.metric[:4]] == ["2", "17", "18", "8"]

    # 5. Historical session selector retrieves Session #1 accurately
    session_box = next(s for s in at.sidebar.selectbox if "Filter Dashboard" in s.label)
    session_box.set_value(1).run()
    assert not at.exception
    assert [m.value for m in at.metric[:4]] == ["2", "14", "15", "5"]

    # 6. Alert filters (Severity=CRITICAL, Location=warehouse)
    sev_box = next(s for s in at.selectbox if s.label == "Severity Filter")
    sev_box.set_value("CRITICAL").run()
    assert not at.exception
    assert len(at.dataframe[0].value) == 1

    # 7. Explorer filters (Object Type=truck, Colour=blue, Location=main_gate)
    obj_box = next(s for s in at.selectbox if s.label == "Object Type")
    obj_box.set_value("truck").run()
    colour_box = next(s for s in at.selectbox if s.label == "Colour")
    colour_box.set_value("blue").run()
    loc_box = next(s for s in at.selectbox if s.label == "Location" and "main_gate" in s.options)
    loc_box.set_value("main_gate").run()
    assert not at.exception

    # 8. AI Security Analyst Q&A preset button & answer rendering
    preset_btn = next(
        b for b in at.button if b.label == "How many times did the blue truck appear?"
    )
    preset_btn.click().run()
    assert not at.exception
    assert any("Observed 3 'blue truck' sighting(s)" in s.value for s in at.success)

    # Confirm DB contains both sessions cleanly
    db = DatabaseManager(test_db_path)
    assert len(db.list_sessions()) == 2
