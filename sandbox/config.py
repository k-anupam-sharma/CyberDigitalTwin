"""Configuration loader for the Download Sandbox."""

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class WatcherConfig(BaseModel):
    watch_dir: str = "~/Downloads"
    quarantine_dir: str = "./quarantine"
    poll_interval_seconds: float = 2.0
    risky_extensions: list[str] = Field(
        default_factory=lambda: [".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".dll", ".scr"]
    )
    trusted_publishers: list[str] = Field(
        default_factory=lambda: [
            "Microsoft Corporation",
            "Google LLC",
            "Adobe Inc.",
            "Mozilla Corporation",
            "Apple Inc.",
        ]
    )


class LLMConfig(BaseModel):
    base_url: str = "http://localhost:1234/v1"
    model: str = "auto"
    temperature: float = 0.2
    timeout: float = 15.0


class PathsConfig(BaseModel):
    db_path: str = "./data/sandbox.db"
    reports_dir: str = "./reports"


class SandboxConfig(BaseModel):
    watcher: WatcherConfig = Field(default_factory=WatcherConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)


def load_config(path: str | Path = "config.yaml") -> SandboxConfig:
    p = Path(path)
    if not p.exists():
        return SandboxConfig()
    with p.open("r", encoding="utf-8") as f:
        raw: dict[str, Any] = yaml.safe_load(f) or {}
    return SandboxConfig.model_validate(raw)
