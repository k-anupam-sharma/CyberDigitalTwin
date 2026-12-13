"""Configuration loader for the AI Cybersecurity Digital Twin."""

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class LLMConfig(BaseModel):
    base_url: str = "http://localhost:1234/v1"
    model: str = "auto"
    temperature: float = 0.2
    timeout: float = 15.0


class TelemetryConfig(BaseModel):
    snapshot_interval_seconds: int = 5
    lan_scan_ports: list[int] = Field(default_factory=lambda: [22, 80, 443, 445, 3389, 8000, 8080])
    lan_scan_timeout: float = 0.25
    lan_scan_rate_limit_delay: float = 0.02


class SimulationConfig(BaseModel):
    monte_carlo_trials: int = 5000
    max_path_length: int = 5


class PredictionConfig(BaseModel):
    ewma_alpha: float = 0.35
    min_history_for_anomaly: int = 10
    anomaly_contamination: float = 0.1


class PathsConfig(BaseModel):
    data_dir: str = "./data"
    db_path: str = "./data/twin.db"
    reports_dir: str = "./reports"
    assets_file: str = "./assets.yaml"


class AppConfig(BaseModel):
    llm: LLMConfig = Field(default_factory=LLMConfig)
    telemetry: TelemetryConfig = Field(default_factory=TelemetryConfig)
    simulation: SimulationConfig = Field(default_factory=SimulationConfig)
    prediction: PredictionConfig = Field(default_factory=PredictionConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)


def load_config(path: str | Path = "config.yaml") -> AppConfig:
    """Load configuration from YAML, falling back to defaults if missing."""
    p = Path(path)
    if not p.exists():
        return AppConfig()
    with p.open("r", encoding="utf-8") as f:
        raw: dict[str, Any] = yaml.safe_load(f) or {}
    return AppConfig.model_validate(raw)


def load_assets_overrides(path: str | Path = "assets.yaml") -> dict[str, Any]:
    """Load optional user-editable asset criticality overrides."""
    p = Path(path)
    if not p.exists():
        return {"processes": {}, "ports": {}}
    with p.open("r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    return {
        "processes": raw.get("processes") or {},
        "ports": raw.get("ports") or {},
    }
