# Drone Security Analyst — Architecture & Implementation Plan

> **Project Goal:** Build a clean, modular, testable prototype of **Drone Security Analyst**, an AI-powered property monitoring system designed for the FlytBase Agentic AI Engineer assignment.

---

## Why This Design Works for an Interview (Big Picture)

In real-world drone security (such as FlytBase's autonomous drone operations), a drone flies a patrol route and sends two streams of data:
1. **Video frames** (what the camera sees)
2. **Telemetry** (where the drone is: GPS coordinates, altitude, timestamp, zone name)

A beginner mistake is mixing camera parsing, security rules, database SQL, and UI code into one big Python script. In this project, we separate the system into **independent layers** (Input → Analysis → State & Rules → Storage → Agent → UI).

**Interview talking point:** *"Even though our prototype simulates video frames as timestamped text descriptions, the pipeline is built behind clean interfaces. Swapping the text simulator for a real RTSP video stream + Vision-Language Model (VLM) and MAVLink telemetry only requires replacing the input adapter—the rule engine, SQLite indexer, Q&A agent, and dashboard stay untouched."*

---

## 1. Complete Project Architecture

```text
+-------------------------------------------------------------------------+
|                        1. INPUT / SIMULATION LAYER                      |
|  - Simulated Scenario Generator (JSON/Python patrol scripts)            |
|  - Emits two independent streams:                                       |
|    1) VideoFrame(timestamp, description)                                |
|    2) TelemetryRecord(timestamp, lat, lon, altitude_m, location)        |
|  - Timestamp Correlator matches each frame to nearest telemetry record  |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|                        2. VIDEO ANALYSIS LAYER                          |
|  - FrameAnalyzer: Extracts objects (type, colour, activity)             |
|  - SessionTracker: Groups matching appearance signatures (e.g.          |
|    "blue_truck"), counts repeat observations, and tracks dwell context  |
|    (distinguishing similar appearances from confirmed unique identity)  |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|                    3. SECURITY INTELLIGENCE LAYER                       |
|  - RuleEngine (configurable rules: night hours, restricted zones,       |
|    loitering threshold, repeat visits, alert cooldowns)                 |
|  - Outputs: Alert(severity, timestamp, location, explanation)           |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|                     4. FRAME INDEXING & STORAGE LAYER                   |
|  - SQLite Database (Repository pattern)                                 |
|  - Indexed tables: sessions, frames, detected_objects, alerts           |
|  - Fast search by timestamp, object_type, colour, location              |
+------------------------------------+------------------------------------+
                                     |
                  +------------------+------------------+
                  |                                     |
                  v                                     v
+----------------------------------+  +-----------------------------------+
|      5. AGENTIC Q&A LAYER        |  |     6. PRESENTATION LAYER         |
|  - SecurityAnalystAgent          |  |  - Streamlit Dashboard            |
|  - Converts user questions into  |  |  - Run simulation, view KPIs,     |
|    SQLite queries (zero-halluc.) |  |    timeline, alerts, search,      |
|  - Generates 1-sentence summary  |  |    drone telemetry map, & Q&A     |
|  - Separates Facts vs Assumptions|  |                                   |
+----------------------------------+  +-----------------------------------+
```

### Key Architectural Decisions (Explained Simply)

1. **Deterministic Extraction & SQLite-Backed Q&A (No LLM Dependencies Initially):**
   - *Decision:* Use a structured parser (keyword/pattern matching + normalized vocabulary) for frame analysis and a deterministic intent/SQL query engine for Q&A. No external LLM APIs or agent frameworks are used initially.
   - *Why:* Deterministic logic runs offline, costs \$0, never hallucinates facts, and makes `pytest` 100% reproducible.
2. **Timestamp-Based Telemetry Correlation:**
   - *Decision:* Keep raw video frames and drone telemetry as separate timestamped records and correlate each frame to the nearest available telemetry record (recording the time delta).
   - *Why:* On real drones, camera FPS (e.g. 30 Hz) and GPS/telemetry rates (e.g. 1–10 Hz) are asynchronous. Correlating by nearest timestamp mirrors real drone pipelines.
3. **Observations vs. Confirmed Identities:**
   - *Decision:* Group repeated appearances by an `appearance_signature` (e.g., `blue_truck`) while explicitly avoiding claims that two similar-looking objects are guaranteed to be the same physical entity.
   - *Why:* Text descriptions (and basic cameras without license-plate OCR or Re-ID) only observe attributes, not confirmed identity.
4. **Statefulness via `SessionTracker`:**
   - *Decision:* Keep an in-memory session context object while processing frames sequentially.
   - *Why:* Detecting *loitering* or *repeated vehicle appearances* is impossible by looking at a single frame in isolation—you need memory of previous frames in the session.
5. **Configurable Rules + Cooldown Window:**
   - *Decision:* Define security policies in a configuration file (`config/rules.yaml`) rather than hardcoding `if/else` numbers everywhere.
   - *Why:* Prevents alert fatigue and allows tuning without touching application logic.

---

## 2. Folder Structure

```text
Drone Security Analyst/
├── PROJECT_PLAN.md                 # Architecture & implementation plan
├── requirements.txt                # Runtime deps: streamlit, pandas, pyyaml
├── requirements-dev.txt            # Test tooling (pytest) plus runtime deps
├── README.md                       # Setup, usage, and architecture overview
│
├── config/
│   └── rules.yaml                  # Configurable zones, night hours, thresholds, cooldowns
│
├── data/
│   ├── scenarios/
│   │   └── sample_patrol.json      # Realistic simulated patrol (normal + suspicious events)
│   └── drone_security.db           # Auto-created SQLite DB at runtime (gitignored)
│
├── src/
│   ├── __init__.py
│   ├── models.py                   # Dataclasses: Telemetry, FrameInput, DetectedObject, Alert, etc.
│   ├── simulator.py                # Generates/loads simulated frames & telemetry across 4 zones
│   ├── analyzer.py                 # Extracts objects (type, colour, activity) + SessionTracker
│   ├── rules.py                    # Configurable security rule engine + cooldown deduplication
│   ├── database.py                 # SQLite schema creation, indexing, insert & search queries
│   ├── pipeline.py                 # Orchestrates Simulator -> Analyzer -> Rules -> Database
│   └── agent.py                    # SecurityAnalystAgent (Q&A, 1-sentence summary, Facts vs Assumptions)
│
├── app.py                          # Polished Streamlit dashboard entry point
│
└── tests/
    ├── __init__.py
    ├── test_config_and_models.py   # Data contracts & YAML rules validation tests
    ├── test_simulator.py           # Telemetry generation, scenario loading & correlation tests
    ├── test_analyzer.py            # Object extraction, synonyms, word boundaries & tracker tests
    ├── test_rules.py               # Nighttime alerts, loitering, cooldowns & edge case tests
    ├── test_database.py            # SQLite schema, indexing, search & rollback tests
    ├── test_agent.py               # Q&A accuracy, summary generation, facts vs assumptions & SQL safety
    └── test_app.py                 # Streamlit AppTest clean-DB end-to-end dashboard verification
```

---

## 3. Module Responsibilities

| Module | Primary Responsibility | Inputs | Outputs |
| :--- | :--- | :--- | :--- |
| `src/models.py` | Central data contracts (types shared across all modules). | — | `Telemetry`, `FrameInput`, `DetectedObject`, `TrackedEntity`, `Alert`, `ProcessedFrame`, `AgentResponse` |
| `src/simulator.py` | Produces realistic simulated drone patrol streams across `main_gate`, `parking_area`, `garage`, and `warehouse` with realistic GPS coordinates and altitudes. | Scenario JSON or generator config | Stream/list of `FrameInput` objects |
| `src/analyzer.py` | 1. `FrameAnalyzer`: Parses text descriptions into `DetectedObject`s (`type`, `colour`, `activity`).<br>2. `SessionTracker`: Groups appearances into `entity_key`s (e.g., `blue_truck`), counts repeats, and tracks dwell/loitering across frames. | `FrameInput` + session state | List of `DetectedObject` + updated `SessionContext` |
| `src/rules.py` | Evaluates each frame + session context against configurable rules (`rules.yaml`). Applies cooldowns so normal or duplicate events don't spam alerts. | `FrameInput`, detections, `SessionContext`, rule config | List of `Alert` objects |
| `src/database.py` | Manages SQLite connection, creates tables & indexes, saves frames/telemetry/objects/alerts, and provides filtered search & aggregation queries. | Processed frames & search filters | Stored rows, Pandas DataFrames, query dicts |
| `src/pipeline.py` | Connects all backend stages into a clean `MonitoringPipeline` class used by both `app.py` and tests. | Scenario frames + DB path + rules | `SessionSummary` & processed records |
| `src/agent.py` | Answers natural-language security questions, builds a 1-sentence monitoring summary, and formats responses into **Answer**, **Detected Facts**, and **Assumptions**. | User question + `DatabaseManager` | `AgentResponse` |
| `app.py` | Interactive Streamlit UI: run simulation, view KPIs, 1-sentence summary, alerts, timeline, searchable frame table, telemetry map, and Q&A assistant. | User interactions | Interactive web dashboard |

---

## 4. Database Schema (SQLite)

We use a **normalized relational schema** rather than dumping everything into one JSON string. This allows fast, exact SQL filtering by `timestamp`, `object_type`, `colour`, and `location`, and converts cleanly into Pandas DataFrames for Streamlit.

```sql
-- 1. Monitoring Sessions (tracks each simulation or patrol run)
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_key TEXT NOT NULL UNIQUE,
    session_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    started_at TEXT,
    ended_at TEXT,
    total_frames INTEGER NOT NULL DEFAULT 0
);

-- 2. Telemetry Records (correlated to frames by nearest timestamp)
CREATE TABLE IF NOT EXISTS telemetry_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    latitude REAL NOT NULL,
    longitude REAL NOT NULL,
    altitude_m REAL NOT NULL,
    location TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);

-- 3. Processed Frames (linked to nearest telemetry_id when within tolerance)
CREATE TABLE IF NOT EXISTS frames (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    frame_number INTEGER NOT NULL,
    telemetry_id INTEGER,
    telemetry_delta_seconds REAL,
    timestamp TEXT NOT NULL,
    description TEXT NOT NULL,
    location TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    FOREIGN KEY (telemetry_id) REFERENCES telemetry_records(id) ON DELETE SET NULL,
    UNIQUE (session_id, frame_number)
);

-- 4. Object Observations (1-to-many per frame; visual signature != confirmed identity)
CREATE TABLE IF NOT EXISTS object_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    frame_db_id INTEGER NOT NULL,
    frame_number INTEGER NOT NULL,
    object_type TEXT NOT NULL,
    colour TEXT,
    activity TEXT,
    location TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    appearance_signature TEXT NOT NULL,
    observation_count INTEGER NOT NULL,
    is_confirmed_identity INTEGER NOT NULL DEFAULT 0,
    identity_note TEXT,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    FOREIGN KEY (frame_db_id) REFERENCES frames(id) ON DELETE CASCADE
);

-- 5. Security Alerts & Frame Links
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    alert_id TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    location TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    explanation TEXT NOT NULL,
    appearance_signature TEXT,
    frame_number INTEGER,
    frame_ids_json TEXT NOT NULL,
    observed_facts_json TEXT NOT NULL,
    rule_assumptions_json TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    UNIQUE (session_id, alert_id)
);

CREATE TABLE IF NOT EXISTS alert_frames (
    alert_db_id INTEGER NOT NULL,
    frame_db_id INTEGER NOT NULL,
    PRIMARY KEY (alert_db_id, frame_db_id),
    FOREIGN KEY (alert_db_id) REFERENCES alerts(id) ON DELETE CASCADE,
    FOREIGN KEY (frame_db_id) REFERENCES frames(id) ON DELETE CASCADE
);
```

---

## 5. Event Detection & Alert Logic

To satisfy *"detect suspicious activities using configurable rules"* and *"avoid generating alerts for every normal appearance"*, every frame goes through a **two-stage evaluation**:

### Stage A: Context & Entity Extraction (`src/analyzer.py`)
1. Parse frame text for:
   - **Object types:** `person` (person/man/woman/individual/pedestrian), `car` (car/sedan/suv), `truck` (truck/pickup/van), `motorcycle` (motorcycle/motorbike/bike).
   - **Colours:** `blue`, `red`, `white`, `black`, `silver`, `grey`, `green`, `yellow`, etc. (defaults to `unknown` if omitted).
   - **Activities:** `loitering`, `lingering`, `walking`, `running`, `parked`, `passing`, `entering`, `exiting`, `unloading`.
2. Build an **`appearance_signature`** (e.g., `blue_truck` or `black_car` or `unknown_person`) with `is_confirmed_identity = False` and update `SessionTracker`:
   - Increment observation counts across the session without claiming confirmed unique physical identity.
   - Track consecutive/recent observations at the same location within a configurable time window (for loitering duration checks).

### Stage B: Configurable Security Rules (`config/rules.yaml` + `src/rules.py`)

Configurable parameters:
- **Nighttime window:** `22:00` to `05:00`
- **Zone classification:**
  - Always-restricted zones (presence alerting enabled): `warehouse`, `garage`
  - Nighttime-restricted zone: `main_gate`
  - Public/semi-open zone: `parking_area`
- **Loitering threshold:** `>= 3` nighttime person observations at a restricted location within `15 minutes` spanning at least `5 minutes`.
- **Repeated vehicle threshold:** `>= 3` observations of the same vehicle `appearance_signature` (`car`/`truck`/`motorcycle`) combined with suspicious context (nighttime, restricted zone, or multi-zone travel, ignoring stationary `parked` cars in open lots).
- **Cooldown window:** `10 minutes` per `(alert_type, location, dedup_key)` to prevent duplicate alerts on consecutive frames of the same ongoing incident.

#### Implemented Rules

| Rule Name | Trigger Condition | Severity | Example Explanation |
| :--- | :--- | :--- | :--- |
| `nighttime_loitering` | `person` observed `>= 3` times over `>= 5` mins within `15` mins at a restricted zone during nighttime (`22:00–05:00`) | **HIGH** (`main_gate`) / **CRITICAL** (`warehouse`, `garage`) | *"Person detected loitering in restricted area 'warehouse' during nighttime hours (3 observations across 9.0 minutes)."* |
| `restricted_area_presence` | Object detected in a zone with `alert_on_presence: true` (`warehouse`, `garage`) | **MEDIUM** (daytime) / **HIGH** (nighttime) | *"Object detected in restricted area 'garage' during nighttime hours: black car (parked)."* |
| `repeated_suspicious_activity` | Vehicle `appearance_signature` observed `>= 3` times with suspicious context (nighttime, restricted zone, or multi-zone non-parked activity) | **MEDIUM** (daytime) / **HIGH** (nighttime) | *"Repeated observations matching 'blue truck' (3 times across main_gate, warehouse) met suspicious activity criteria."* |
| **Normal Traffic (Suppressed)** | Single daytime car or repeat parked car in `parking_area`, normal daytime `main_gate` entry/exit | **NO ALERT** | Stored in `frames` and `object_observations` for search & Q&A, without alert noise. |

### How the Agent Distinguishes Facts from Assumptions (`src/agent.py`)
Every answer returned by `SecurityAnalystAgent` explicitly separates:
- **Detected Facts:** Directly read from SQLite rows (timestamps, locations, observation counts, alert IDs).
- **Assumptions & Limitations:** Explicit notes on inference boundaries—for example:
  - *"Count reflects total frame-level observations matching the visual attributes (`blue_truck`); without license-plate or Re-ID data, repeated sightings are not confirmed to be the same physical object."*
  - *"Nighttime window defined by rules.yaml as 22:00–05:00."*

---

## 6. Implementation Milestones

We will build and verify the project step by step:

- **Milestone 1: Project Setup, Models & Config**
  - Create folder structure, `requirements.txt`, `config/rules.yaml`, and `src/models.py`.
- **Milestone 2: Simulator & Video Analysis (`simulator.py` + `analyzer.py`)**
  - Build scenario generator covering all 4 locations (`main_gate`, `parking_area`, `garage`, `warehouse`), day & night timestamps, normal traffic, repeat vehicle (`blue truck`), and loitering.
  - Implement `FrameAnalyzer` + `SessionTracker`.
- **Milestone 3: Security Intelligence & SQLite Storage (`rules.py` + `database.py` + `pipeline.py`)**
  - Implement SQLite schema, indexes, search filters, rule engine with cooldowns, and end-to-end `MonitoringPipeline`.
- **Milestone 4: Agentic Q&A & Monitoring Summary (`agent.py`)**
  - Implement intent/query routing for the target questions ("What objects appeared today?", "How many times did the blue truck appear?", "Were there any security alerts?", "What happened near the main gate?", plus flexible location/colour/type/time queries), 1-sentence summary generator, and Facts vs. Assumptions formatting.
- **Milestone 5: Automated Test Suite (`tests/` via `pytest`)**
  - Write and run comprehensive unit & integration tests (normal detection, repeated vehicles, nighttime alerts, loitering, DB search, agent Q&A, and edge cases).
- **Milestone 6: Polished Streamlit Dashboard (`app.py`) & Documentation (`README.md`)**
  - Build clean UI with simulation runner, KPI metrics, 1-sentence summary, alerts table, event timeline, frame search explorer, telemetry coordinates view, and AI Analyst Q&A panel.
  - Verify dashboard and full test suite end-to-end.

---

## 7. Potential Technical Risks & Mitigation

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| **Alert fatigue (too many alerts on normal frames)** | Evaluators see noisy false positives on every frame of a parked car or daytime visitor. | Separate `parking_area` from restricted zones; add daytime exemptions; enforce per-entity cooldown windows in `rules.py`. |
| **Fragile text parsing on varied frame descriptions** | Missed objects or wrong colours when phrasing changes slightly (e.g., `"navy blue pickup"` vs `"blue truck"`). | Use normalized synonym dictionaries (`pickup -> truck`, `sedan/suv -> car`, `motorbike -> motorcycle`) + clean regex word-boundary matching + fallback to `unknown` rather than crashing. |
| **Agent hallucinating facts or counts** | Agent gives wrong counts for `"blue truck"` or invents alerts. | Route all factual lookups through parameterized SQLite queries in `database.py` and render raw query facts alongside explicit Assumptions. |
| **Entity identity ambiguity** | Two different blue trucks could look like one, or a truck without a colour in one frame won't match. | Explicitly document this as an **Assumption** in the agent's output (`entity_key = colour_type`) and explain how real drone deployments use license plate OCR / Re-ID embeddings. |
| **SQLite locking or stale state across Streamlit reruns** | Streamlit re-runs `app.py` on every click, which could duplicate data or lock SQLite. | Use clean session IDs, parameterized short-lived connections (or `check_same_thread=False` safely wrapped), and an explicit "Run New Simulation" / "Reset Database" control. |

---

## 8. Realistic 2-Day Scope (Deliverable Feature List)

Everything below is realistic, high-impact, and achievable within **2 days**:

### Day 1 — Core Engine, Storage & Tests
- [x] Modular Python package (`models`, `simulator`, `analyzer`, `rules`, `database`, `pipeline`)
- [x] Timestamp-based frame-to-telemetry correlation
- [x] Curated realistic patrol dataset (`sample_patrol.json`) spanning day & night across `main_gate`, `parking_area`, `garage`, and `warehouse`
- [x] Configurable security rules (`rules.yaml`) with severity levels & cooldown deduplication
- [x] SQLite indexing + search by timestamp, object type, colour, and location
- [x] Core `pytest` suite covering detection, repeated vehicles, nighttime loitering (positive & negative), cooldowns (positive & negative), search, and edge cases

### Day 2 — Agentic Q&A, Streamlit Dashboard & Polish
- [x] Deterministic SQLite-backed `SecurityAnalystAgent` answering all required queries + flexible location/object/time queries
- [x] 1-sentence monitoring summary generator
- [x] Explicit **Detected Facts** vs. **Assumptions & Identity Limitations** separation in every agent response
- [x] Polished Streamlit dashboard (`app.py`):
  - One-click simulation runner (with option to run preset scenario or custom frame injection)
  - Overview KPI cards & 1-sentence monitoring summary
  - Security Alerts panel & chronological Event Timeline
  - Interactive Frame & Object Search (filter by timestamp, object type, colour, location)
  - Telemetry overview (zone coverage, altitude & GPS coordinates plot)
  - AI Security Analyst Q&A query panel with quick-test buttons
- [x] Final `pytest` verification and clean `README.md` with interview-ready architecture notes

---

## Status
All Milestones 1–6 have been implemented and verified against the test suite (`tests/`).
