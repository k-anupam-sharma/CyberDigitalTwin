"""Pydantic data models for telemetry snapshots, digital twin state, and risk outputs."""

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field


class ProcessInfo(BaseModel):
    pid: int
    name: str
    exe: str | None = None
    username: str | None = None
    privilege_level: Literal["SYSTEM/admin", "user", "unknown"] = "unknown"


class ListeningPort(BaseModel):
    port: int
    protocol: str = "tcp"
    bind_address: str
    exposure: Literal["loopback-only", "all-interfaces", "private-LAN", "public"] = "loopback-only"
    pid: int | None = None
    process_name: str | None = None


class ConnectionInfo(BaseModel):
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    status: str
    pid: int | None = None
    process_name: str | None = None


class NetworkInterfaceInfo(BaseModel):
    name: str
    addresses: list[str] = Field(default_factory=list)


class LanHostInfo(BaseModel):
    ip: str
    open_ports: list[int] = Field(default_factory=list)


class SystemSnapshot(BaseModel):
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    hostname: str
    os_name: str
    os_version: str
    logged_in_users: list[str] = Field(default_factory=list)
    interfaces: list[NetworkInterfaceInfo] = Field(default_factory=list)
    processes: list[ProcessInfo] = Field(default_factory=list)
    listening_ports: list[ListeningPort] = Field(default_factory=list)
    connections: list[ConnectionInfo] = Field(default_factory=list)
    lan_hosts: list[LanHostInfo] = Field(default_factory=list)


class AttackPath(BaseModel):
    nodes: list[str]
    probability: float
    mitre_techniques: list[str] = Field(default_factory=list)


class AssetRisk(BaseModel):
    asset_id: str
    label: str
    node_type: str
    compromise_probability: float
    criticality: float
    criticality_source: str  # "assets.yaml" or "inferred"
    expected_impact: float
    trend_direction: Literal["↑", "↓", "→"] = "→"
    forecast_next_impact: float = 0.0
    top_paths: list[AttackPath] = Field(default_factory=list)
    formula_breakdown: dict[str, Any] = Field(default_factory=dict)


class SnapshotDiffEvent(BaseModel):
    timestamp: str
    event_type: str
    description: str
    severity: Literal["info", "medium", "high"] = "info"
