"""Live Rich terminal dashboard for the AI Cybersecurity Digital Twin."""

import sys
import time
from typing import Any

from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from twin.collectors import collect_snapshot, diff_snapshots
from twin.config import AppConfig, load_assets_overrides
from twin.graph import build_twin_graph
from twin.llm import LMStudioClient
from twin.models import AssetRisk, SnapshotDiffEvent, SystemSnapshot
from twin.predict import extract_and_detect_anomalies, forecast_risks
from twin.simulate import run_monte_carlo
from twin.storage import TwinStorage


def _key_pressed_q() -> bool:
    """Non-blocking check for 'q' key press on Windows."""
    if sys.platform == "win32":
        import msvcrt

        if msvcrt.kbhit():
            ch = msvcrt.getwch()
            return ch.lower() == "q"
    return False


def _build_layout(
    snapshot: SystemSnapshot,
    risks: list[AssetRisk],
    events: list[SnapshotDiffEvent],
    anomaly_info: dict[str, Any],
    ai_text: str,
    sync_status: dict[str, Any],
) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="body", ratio=5),
        Layout(name="footer", ratio=2, minimum_size=6),
    )
    layout["body"].split_row(
        Layout(name="left", ratio=1),
        Layout(name="right", ratio=1),
    )
    layout["left"].split_column(
        Layout(name="summary", ratio=1, minimum_size=7),
        Layout(name="events", ratio=1, minimum_size=6),
    )
    layout["right"].split_column(
        Layout(name="risks", ratio=2, minimum_size=8),
        Layout(name="paths", ratio=1, minimum_size=6),
    )

    # Header
    cache_note = "Cache: OK" if sync_status else "Cache: Empty (run `sync`)"
    header_txt = Text(
        f" AI Cybersecurity Digital Twin | {snapshot.hostname} ({snapshot.os_name}) | {cache_note} | Press 'q' to quit ",
        style="bold white on blue",
    )
    layout["header"].update(Panel(header_txt, border_style="blue"))

    # Twin Summary
    summary_table = Table.grid(padding=(0, 1))
    summary_table.add_column(style="bold cyan", no_wrap=True)
    summary_table.add_column(overflow="ellipsis")
    summary_table.add_row("Updated:", snapshot.timestamp[11:19] + " UTC")
    summary_table.add_row("Open Ports:", str(len(snapshot.listening_ports)))
    summary_table.add_row("Processes:", str(len(snapshot.processes)))
    summary_table.add_row("Connections:", str(len(snapshot.connections)))
    summary_table.add_row("Anomalies:", anomaly_info.get("message", "N/A"))
    layout["summary"].update(Panel(summary_table, title="Twin Summary", border_style="cyan"))

    # Live Events
    ev_lines = []
    for e in events[-5:]:
        color = "red" if e.severity == "high" else ("yellow" if e.severity == "medium" else "green")
        ev_lines.append(f"[{color}][{e.timestamp[11:19]}] {e.description}[/{color}]")
    layout["events"].update(
        Panel("\n".join(ev_lines) or "No events yet.", title="Live Events", border_style="yellow")
    )

    # Top Risks Table
    risk_table = Table(expand=True, box=None, padding=(0, 1))
    risk_table.add_column("Asset", style="bold", no_wrap=True, overflow="ellipsis")
    risk_table.add_column("Prob", justify="right", no_wrap=True)
    risk_table.add_column("Crit", justify="right", no_wrap=True)
    risk_table.add_column("Impact", justify="right", no_wrap=True)
    risk_table.add_column("Trend", justify="center", no_wrap=True)
    for r in risks[:6]:
        imp_style = "red" if r.expected_impact >= 4.0 else ("yellow" if r.expected_impact >= 2.0 else "green")
        risk_table.add_row(
            r.label[:24],
            f"{r.compromise_probability:.1%}",
            f"{r.criticality:.1f}",
            f"[{imp_style}]{r.expected_impact:.2f}[/{imp_style}]",
            r.trend_direction,
        )
    layout["risks"].update(Panel(risk_table, title="Top Risks (Monte Carlo)", border_style="red"))

    # Attack Path Viewer
    path_lines = []
    for r in risks[:2]:
        if r.top_paths:
            p = r.top_paths[0]
            chain = " -> ".join(p.nodes)
            tech = p.mitre_techniques[0] if p.mitre_techniques else "N/A"
            path_lines.append(f"[bold]{r.label[:22]}[/bold] ({p.probability:.1%}): {chain}\n  MITRE: {tech}")
    layout["paths"].update(
        Panel("\n".join(path_lines) or "No attack paths sampled.", title="Attack Path Viewer", border_style="magenta")
    )

    # AI Analyst
    layout["footer"].update(
        Panel(
            Text(ai_text.strip() or "Waiting for analysis...", overflow="fold"),
            title="AI Analyst (LM Studio)",
            border_style="green",
        )
    )
    return layout


def run_monitor(config: AppConfig, allow_lan: bool = False, max_cycles: int | None = None) -> None:
    """Run the live Digital Twin monitoring loop."""
    console = Console()
    storage = TwinStorage(config.paths.db_path)
    overrides = load_assets_overrides(config.paths.assets_file)
    llm = LMStudioClient(config.llm)
    mitre_cache = storage.get_mitre_techniques()
    sync_status = storage.get_sync_status()

    prev_snapshot: SystemSnapshot | None = storage.get_latest_snapshot()
    ai_text = "Initializing AI Analyst..."
    cycles = 0

    with Live(console=console, refresh_per_second=4, screen=True) as live:
        while True:
            snapshot = collect_snapshot(
                allow_lan=allow_lan,
                lan_ports=config.telemetry.lan_scan_ports,
                lan_timeout=config.telemetry.lan_scan_timeout,
                lan_delay=config.telemetry.lan_scan_rate_limit_delay,
            )
            storage.save_snapshot(snapshot)

            new_events = diff_snapshots(prev_snapshot, snapshot)
            storage.save_events(new_events)
            recent_events = storage.get_recent_events(limit=15)

            graph = build_twin_graph(snapshot, storage=storage, assets_overrides=overrides)
            risks = run_monte_carlo(
                graph,
                trials=config.simulation.monte_carlo_trials,
                max_path_length=config.simulation.max_path_length,
                mitre_cache=mitre_cache,
            )
            risks = forecast_risks(risks, storage, alpha=config.prediction.ewma_alpha)
            storage.save_risks(snapshot.timestamp, risks)

            anomaly_info = extract_and_detect_anomalies(
                snapshot,
                storage,
                min_history=config.prediction.min_history_for_anomaly,
                contamination=config.prediction.anomaly_contamination,
            )

            # Trigger LLM explanation on baseline or meaningful changes
            if prev_snapshot is None or any(e.event_type != "baseline" for e in new_events):
                context = {
                    "host": snapshot.hostname,
                    "events": [e.model_dump() for e in new_events[:5]],
                    "top_risks": [
                        {
                            "asset": r.label,
                            "compromise_probability": r.compromise_probability,
                            "criticality": r.criticality,
                            "expected_impact": r.expected_impact,
                            "trend": r.trend_direction,
                        }
                        for r in risks[:5]
                    ],
                    "anomalies": anomaly_info,
                }
                ai_text = ""
                for token in llm.stream_analysis(context, "Explain what changed and why risk moved."):
                    ai_text += token
                    live.update(
                        _build_layout(snapshot, risks, recent_events, anomaly_info, ai_text[-900:], sync_status)
                    )
                    if _key_pressed_q():
                        return

            live.update(_build_layout(snapshot, risks, recent_events, anomaly_info, ai_text[-900:], sync_status))
            prev_snapshot = snapshot
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break

            # Wait for next interval while checking for 'q'
            steps = int(config.telemetry.snapshot_interval_seconds * 5)
            for _ in range(max(1, steps)):
                if _key_pressed_q():
                    return
                time.sleep(0.2)
