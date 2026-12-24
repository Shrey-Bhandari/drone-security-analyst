"""End-to-end frame processing pipeline (Simulation -> Correlation -> Analysis -> Rules)."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Optional, Union

from src.analyzer import FrameAnalyzer, SessionTracker
from src.config import load_rules_config
from src.database import DatabaseManager
from src.models import CorrelatedFrame, ProcessedFrame, SecurityRulesConfig
from src.rules import SecurityRuleEngine
from src.simulator import correlate_frames_with_telemetry, load_patrol_scenario


class MonitoringPipeline:
    """Orchestrates frame analysis and security rule evaluation for a monitoring session."""

    def __init__(
        self,
        config: Optional[SecurityRulesConfig] = None,
        db: Optional[DatabaseManager] = None,
    ) -> None:
        self.config = config or load_rules_config()
        self.db = db
        self.tracker = SessionTracker(FrameAnalyzer())
        self.rule_engine = SecurityRuleEngine(self.config)
        self.last_session_id: Optional[int] = None
        self.last_inserted_new: Optional[bool] = None

    def process_frame(self, frame: CorrelatedFrame) -> ProcessedFrame:
        """Analyze one correlated frame and evaluate security rules."""
        detections = self.tracker.process_frame(frame)
        alerts = self.rule_engine.evaluate_frame(
            frame=frame,
            detections=detections,
            tracker=self.tracker,
        )
        return ProcessedFrame(frame=frame, detections=detections, alerts=alerts)

    def process_frames(self, frames: Iterable[CorrelatedFrame]) -> list[ProcessedFrame]:
        """Process an ordered stream of correlated frames."""
        return [self.process_frame(frame) for frame in frames]

    def run_scenario(
        self,
        scenario_path: Union[str, Path, None] = None,
        session_key: Optional[str] = None,
    ) -> tuple[str, list[ProcessedFrame]]:
        """Load a scenario JSON file, correlate telemetry, and process all frames."""
        session_name, raw_frames, telemetry = load_patrol_scenario(scenario_path)
        correlated = correlate_frames_with_telemetry(
            frames=raw_frames,
            telemetry_records=telemetry,
            max_time_diff_seconds=self.config.max_telemetry_diff_seconds,
        )
        processed = self.process_frames(correlated)
        if self.db is not None:
            session_id, inserted_new = self.db.save_session(
                session_name=session_name,
                processed_frames=processed,
                session_key=session_key,
            )
            self.last_session_id = session_id
            self.last_inserted_new = inserted_new
        return session_name, processed

    def run_and_persist(
        self,
        scenario_path: Union[str, Path, None] = None,
        db: Optional[DatabaseManager] = None,
        session_key: Optional[str] = None,
    ) -> tuple[int, bool, str, list[ProcessedFrame]]:
        """Run a scenario and persist frames, telemetry, observations, and alerts to SQLite."""
        target_db = db or self.db or DatabaseManager()
        session_name, raw_frames, telemetry = load_patrol_scenario(scenario_path)
        correlated = correlate_frames_with_telemetry(
            frames=raw_frames,
            telemetry_records=telemetry,
            max_time_diff_seconds=self.config.max_telemetry_diff_seconds,
        )
        processed = self.process_frames(correlated)
        session_id, inserted_new = target_db.save_session(
            session_name=session_name,
            processed_frames=processed,
            session_key=session_key,
        )
        self.last_session_id = session_id
        self.last_inserted_new = inserted_new
        return session_id, inserted_new, session_name, processed
