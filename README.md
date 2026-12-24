# Drone Security Analyst

**A simulation-based property security monitoring prototype with a Streamlit dashboard, configurable alert rules, and SQLite-backed investigation.**

Originally built for the **FlytBase Agentic AI Engineer** hiring assignment.

> **Scope and safety:** Video inputs are simulated timestamped text descriptions, and telemetry—including GPS coordinates—is synthetic. This prototype does **not** process real drone video, run computer vision, connect to physical drone hardware, or provide flight control. It is not a production-ready security system. Repeated visual attributes are observations, not identity: physical person re-identification (and vehicle re-identification) is not implemented.

---

## Features
- **Simulated Drone Inputs:** Timestamped text frame descriptions + independent GPS/altitude telemetry across `main_gate`, `parking_area`, `garage`, and `warehouse`, correlated by nearest timestamp (`bisect_left` within a configurable tolerance).
- **Video Frame Analysis:** Deterministic extraction of `person`, `car`, `truck`, and `motorcycle` with colour, activity, synonym normalization, negation handling, and word-boundary matching.
- **Cautious Temporal Context:** Groups repeated appearances by `appearance_signature` (e.g. `blue_truck`) while explicitly setting `is_confirmed_identity = False` so visual similarity is never conflated with confirmed physical identity.
- **Configurable Security Intelligence:** YAML-driven rules (`config/rules.yaml`) for `nighttime_loitering`, `restricted_area_presence`, and `repeated_suspicious_activity` with cooldown deduplication and non-malicious, factual explanations.
- **SQLite Frame Indexing:** Normalized relational schema with foreign keys, indexes, single-transaction writes, duplicate-session prevention, and combined search filters.
- **Deterministic SQLite-Backed Q&A:** Answers monitoring questions directly from parameterized SQL queries, generates a one-sentence monitoring summary, and separates **Detected Facts** from **Assumptions / Limitations**.
- **Streamlit Dashboard:** KPI overview, predefined and custom simulation controls, alert and location filters, chronological timeline, frame/object explorer, telemetry map, and Q&A analyst.

## Architecture and data flow

```text
Simulated Patrol JSON / Route Generator (src/simulator.py)
        │  RawFrame + TelemetryRecord (correlated by nearest timestamp)
        ▼
FrameAnalyzer & SessionTracker (src/analyzer.py)
        │  DetectedObject (appearance_signature, observation_count, is_confirmed_identity=False)
        ▼
SecurityRuleEngine (src/rules.py + config/rules.yaml)
        │  Alert (severity, frame_ids, observed_facts, rule_assumptions, cooldown dedup)
        ▼
DatabaseManager (src/database.py -> data/drone_security.db)
        │  Indexed SQLite tables + parameterized search
        ├───────────────────────────────────────────┐
        ▼                                           ▼
SecurityAnalystAgent (src/agent.py)        Streamlit Dashboard (app.py)
  - QueryPlan router + 1-sentence summary    - Overview, Alerts, Timeline,
  - Facts vs. Assumptions formatting           Explorer, Telemetry, Q&A
```

| File | Responsibility |
| :--- | :--- |
| `src/models.py` | Immutable `dataclass(frozen=True)` contracts shared across all layers |
| `src/config.py` | Loads and validates `config/rules.yaml` |
| `src/simulator.py` | Generates telemetry, loads `sample_patrol.json`, correlates frames to nearest telemetry by timestamp |
| `src/analyzer.py` | Parses simulated text descriptions (`FrameAnalyzer`) and tracks session history (`SessionTracker`) |
| `src/rules.py` | Evaluates security rules with configurable severities and cooldown deduplication |
| `src/database.py` | Initializes SQLite schema/indexes, saves sessions atomically, prevents duplicate runs, provides search APIs |
| `src/pipeline.py` | Connects simulation, correlation, analysis, rules, and database persistence (`MonitoringPipeline`) |
| `src/agent.py` | Deterministic `QueryPlan` parser, SQLite Q&A executor, and 1-sentence summary generator |
| `app.py` | Polished Streamlit dashboard |

---

The sample scenario is run from the dashboard with **Run Predefined Patrol**. Processing correlates each text frame with the nearest synthetic telemetry point, analyzes the description, evaluates configurable rules, and stores the results in SQLite. The dashboard can then filter alerts, explore frame/object observations and telemetry, and ask supported questions against the stored records.

## Project structure

```text
Drone Security Analyst/
├── app.py
├── PROJECT_PLAN.md
├── SUBMISSION_CHECKLIST.md
├── README.md
├── requirements.txt
├── requirements-dev.txt
├── .gitignore
├── config/
│   └── rules.yaml
├── data/
│   └── scenarios/
│       └── sample_patrol.json     # Synthetic demo input (committed)
│   # drone_security.db is created at runtime and is not committed
├── src/
│   ├── __init__.py
│   ├── models.py
│   ├── config.py
│   ├── simulator.py
│   ├── analyzer.py
│   ├── rules.py
│   ├── database.py
│   ├── pipeline.py
│   └── agent.py
└── tests/
    ├── __init__.py
    ├── test_config_and_models.py
    ├── test_simulator.py
    ├── test_analyzer.py
    ├── test_rules.py
    ├── test_database.py
    ├── test_agent.py
    └── test_app.py
```

---

## Technology stack
Python 3.10+, Streamlit, pandas, PyYAML, SQLite, and pytest.

## Installation and running

### Prerequisites
- Python 3.10 or later (final verification uses Python 3.13.17)

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Open the local URL printed by Streamlit (typically `http://localhost:8501`) and click **Run Predefined Patrol** in the sidebar to load and inspect the sample patrol. The app creates its SQLite database automatically. Set `DRONE_SECURITY_DB_PATH` to choose another local database file.

> **Hosting note:** The default SQLite database is local file storage. On ephemeral hosting, its contents may be lost on restart or redeployment unless persistent storage is configured and the database path is placed on that storage.

### Tests
```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -v
```
On macOS/Linux, run the same two commands from the activated virtual environment.

## Sample patrol and alert rules
`data/scenarios/sample_patrol.json` contains synthetic timestamps, text descriptions, and synthetic GPS/altitude telemetry across four zones for daytime and nighttime examples. It includes ordinary observations and examples intended to exercise the alert rules; the text is parsed deterministically and is not image or video analysis.

Rules in `config/rules.yaml` include:
1. **Nighttime loitering:** At least 3 person observations at a restricted zone within 15 minutes, spanning at least 5 minutes, during 22:00–05:00.
2. **Restricted-area presence:** An observation in zones configured with `alert_on_presence: true` (`warehouse` and `garage`).
3. **Repeated suspicious vehicle observations:** At least 3 matching vehicle appearance signatures plus nighttime, restricted-zone, or multi-zone context; stationary parked-only matches are suppressed.
4. **Cooldown:** Suppresses repeated alerts for the same configured incident key for 10 minutes.

Rules are policy heuristics over simulated observations. They do not establish intent or confirm that repeated observations represent the same person or vehicle.

## SQLite database design (`src/database.py`)
SQLite runs with `PRAGMA foreign_keys = ON` and `PRAGMA journal_mode = WAL`:
- `sessions` — Unique `session_key` (SHA-256 content key prevents duplicate inserts when re-running the same scenario), `session_name`, `started_at`, `ended_at`, `total_frames`.
- `telemetry_records` — `session_id` (FK), `timestamp`, `latitude`, `longitude`, `altitude_m`, `location`.
- `frames` — `session_id` (FK), `frame_number`, `telemetry_id` (nullable FK), `telemetry_delta_seconds`, `timestamp`, `description`, `location`, `UNIQUE(session_id, frame_number)`.
- `object_observations` — `session_id` (FK), `frame_db_id` (FK), `frame_number`, `object_type`, `colour`, `activity`, `location`, `timestamp`, `appearance_signature`, `observation_count`, `is_confirmed_identity`, `identity_note`.
- `alerts` & `alert_frames` — Persisted alerts with `alert_id`, `alert_type`, `severity`, `frame_ids_json`, `observed_facts_json`, `rule_assumptions_json`, and relational bridge rows to `frames`.

## Analyst Q&A
Supported questions include:
- *"What objects appeared today?"*
- *"How many times did the blue truck appear?"*
- *"Were there any security alerts?"*
- *"What happened near the main gate?"*
- *"Were any people detected near the warehouse?"*
- *"Show all vehicles detected at night."*
- *"What security incidents occurred between 2026-12-24T23:00:00 and 2026-12-25T01:00:00?"*

Example output for *"How many times did the blue truck appear?"*:
```text
Answer: Observed 3 'blue truck' sighting(s) across main_gate, warehouse (observation count, not confirmed unique physical entities).

Detected Facts:
- Frame 3 at 2026-12-24T10:15:00 (main_gate): blue truck (activity=passing, signature=blue_truck).
- Frame 6 at 2026-12-24T14:45:00 (warehouse): blue truck (activity=unloading, signature=blue_truck).
- Frame 9 at 2026-12-24T22:35:00 (main_gate): blue truck (activity=passing, signature=blue_truck).

Assumptions / Limitations:
- Count reflects total frame-level observations matching the visual attributes; without license-plate or Re-ID data, repeated sightings are not confirmed to be the same physical object.
```

## Limitations and possible next steps
- Frame analysis parses English text descriptions, not camera pixels; complex grammar and cross-sentence references are not resolved.
- GPS coordinates and telemetry are synthetic scenario data; there is no connection to a real drone, camera, RTSP stream, MAVLink, or FlytBase SDK.
- No physical person re-identification or vehicle re-identification is performed. Matching appearance signatures count observations and cannot establish a unique physical identity.
- Q&A uses deterministic keyword/date parsing and parameterized SQLite queries, not open-ended LLM reasoning.
- SQLite persistence on ephemeral hosting platforms may not survive restarts or redeployments without persistent storage.
- Future work could add real input adapters and computer-vision components, while retaining explicit privacy, identity, safety, and operational validation requirements. Those integrations are not part of this prototype.
