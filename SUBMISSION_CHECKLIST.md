# Submission Checklist — FlytBase Agentic AI Engineer Assignment

Use this checklist before submitting your assignment. Items marked `[x]` are verified locally in this workspace; items marked `[ ]` require your manual completion or external hosting/recording.

## 1. Working Application
- [x] Core modular pipeline implemented (`simulator`, `analyzer`, `rules`, `database`, `pipeline`, `agent`, `app`)
- [x] End-to-end workflow verified from a clean SQLite database (`Simulation → Telemetry Correlation → Frame Analysis → Security Rules → SQLite → Agent Q&A → Streamlit Dashboard`)
- [x] Historical sessions preserved when starting new custom sessions
- [x] Duplicate scenario clicks prevented deterministically

## 2. Test Results
- [x] Automated `pytest` suite passing: **64 passed** across unit, integration, edge-case, SQL injection, and Streamlit `AppTest` checks (`.\.venv\Scripts\pytest.exe -v`)

## 3. Documentation & Architecture
- [x] [README.md](README.md) with architecture, setup, schema, rule explanations, supported questions, and simulated vs. real CV notes
- [x] [PROJECT_PLAN.md](PROJECT_PLAN.md) documenting design decisions and milestones
- [x] [config/rules.yaml](config/rules.yaml) documenting configurable security policies

## 4. Deployment Readiness (Before Publishing)
- [x] `requirements.txt` contains runtime dependencies (`streamlit`, `pandas`, `pyyaml`); `requirements-dev.txt` adds `pytest`
- [x] `.gitignore` excludes Python environments/caches, SQLite files, local environment files, and credential material
- [ ] Verify clean clone/install in target hosting environment (e.g., Streamlit Community Cloud / Render / Hugging Face Spaces)
- [ ] **Public Deployment URL:** *(Not deployed yet — deploy only when ready and paste your live URL here)*

## 5. Written Report (PDF or Google Doc)
- [ ] Export/write concise project report (covering architecture, telemetry correlation, observation vs. confirmed identity design, rule cooldown logic, SQLite schema, and future FlytBase integration)
- [ ] Attach/link report URL or PDF in submission form

## 6. Video Walkthrough (5–8 Minutes, Own Voice)
- [ ] Record 5–8 minute walkthrough demonstrating:
  - Running the predefined patrol from a clean or existing dashboard state
  - Exploring alerts (`ALT-0001`–`ALT-0005`), cooldown deduplication, and `CRITICAL` nighttime loitering
  - Searching `"blue truck"` near `"main_gate"` in Frame & Object Explorer
  - Asking Q&A questions and highlighting **Detected Facts** vs. **Assumptions / Limitations**
  - Explaining how the modular architecture maps to real drone VLM + MAVLink integration
- [ ] Verify audio clarity and screen readability at 1080p

## 7. AI Tool Usage & Development Process Evidence
- [ ] Include brief summary of how AI coding assistance was used milestone-by-milestone (planning, incremental implementation, pytest verification, and manual review of edge cases)
- [ ] Keep `PROJECT_PLAN.md` and git commit history clean as development process evidence
