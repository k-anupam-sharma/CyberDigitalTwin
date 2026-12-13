"""Pytest suite for AI Cybersecurity Digital Twin (uses synthetic test-only fixtures)."""

import pytest

from twin.collectors import diff_snapshots
from twin.graph import build_twin_graph
from twin.models import (
    ConnectionInfo,
    ListeningPort,
    ProcessInfo,
    SystemSnapshot,
)
from twin.simulate import apply_whatif, compute_edge_probability, run_monte_carlo


@pytest.fixture
def sample_snapshot() -> SystemSnapshot:
    """Test-only synthetic snapshot fixture."""
    return SystemSnapshot(
        hostname="test-workstation",
        os_name="Windows",
        os_version="10.0.22631",
        logged_in_users=["student"],
        processes=[
            ProcessInfo(pid=100, name="python.exe", privilege_level="user"),
            ProcessInfo(pid=200, name="lsass.exe", privilege_level="SYSTEM/admin"),
        ],
        listening_ports=[
            ListeningPort(
                port=8000,
                bind_address="0.0.0.0",
                exposure="all-interfaces",
                pid=100,
                process_name="python.exe",
            ),
            ListeningPort(
                port=445,
                bind_address="127.0.0.1",
                exposure="loopback-only",
                pid=200,
                process_name="lsass.exe",
            ),
        ],
        connections=[
            ConnectionInfo(
                local_address="192.168.1.10",
                local_port=54321,
                remote_address="93.184.216.34",
                remote_port=443,
                status="ESTABLISHED",
                pid=100,
                process_name="python.exe",
            )
        ],
    )


def test_edge_probability_scoring():
    prob, breakdown = compute_edge_probability(
        {
            "exposure": "all-interfaces",
            "privilege": "SYSTEM/admin",
            "epss": 0.5,
            "cvss": 8.0,
            "kev_flag": True,
        }
    )
    assert 0.02 <= prob <= 0.95
    assert breakdown["kev_flag"] is True
    assert breakdown["edge_probability"] == round(prob, 4)


def test_graph_building(sample_snapshot: SystemSnapshot):
    g = build_twin_graph(sample_snapshot)
    assert g.has_node("host:test-workstation")
    assert g.has_node("service:8000")
    assert g.has_node("process:python.exe:100")
    assert g.has_node("remote:93.184.216.34")
    assert g.edges["host:test-workstation", "service:8000"]["relation"] == "exposes"


def test_snapshot_diffing(sample_snapshot: SystemSnapshot):
    modified = sample_snapshot.model_copy(deep=True)
    modified.listening_ports.append(
        ListeningPort(
            port=9000,
            bind_address="0.0.0.0",
            exposure="all-interfaces",
            pid=100,
            process_name="python.exe",
        )
    )
    events = diff_snapshots(sample_snapshot, modified)
    assert any(e.event_type == "new_listening_port" and "9000" in e.description for e in events)


def test_whatif_simulation(sample_snapshot: SystemSnapshot):
    g = build_twin_graph(sample_snapshot)
    before, after = apply_whatif(g, close_port=8000, trials=1000)
    before_total = sum(r.expected_impact for r in before)
    after_total = sum(r.expected_impact for r in after)
    assert after_total < before_total
    assert any(r.asset_id == "service:8000" for r in before)
    assert not any(r.asset_id == "service:8000" for r in after)
