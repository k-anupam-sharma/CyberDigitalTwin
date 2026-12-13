"""Typer CLI for the AI Cybersecurity Digital Twin."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import networkx as nx
import typer
from rich.console import Console
from rich.table import Table

from twin.collectors import collect_snapshot
from twin.config import load_assets_overrides, load_config
from twin.dashboard import run_monitor
from twin.graph import build_twin_graph
from twin.llm import LMStudioClient
from twin.predict import forecast_risks
from twin.simulate import apply_whatif, run_monte_carlo
from twin.storage import TwinStorage
from twin.vulns import sync_all

app = typer.Typer(help="AI Cybersecurity Digital Twin - Defensive Threat Modeling & Risk Assessment")
console = Console()


def _get_current_twin(config_path: str = "config.yaml"):
    cfg = load_config(config_path)
    storage = TwinStorage(cfg.paths.db_path)
    overrides = load_assets_overrides(cfg.paths.assets_file)
    snap = storage.get_latest_snapshot() or collect_snapshot()
    graph = build_twin_graph(snap, storage=storage, assets_overrides=overrides)
    mitre = storage.get_mitre_techniques()
    return cfg, storage, snap, graph, mitre


@app.command()
def sync(
    nvd_limit: int = typer.Option(200, help="Number of recent NVD CVEs to fetch."),
    config: str = typer.Option("config.yaml", help="Path to config.yaml"),
) -> None:
    """Download and cache CISA KEV, NVD CVEs, EPSS scores, and MITRE ATT&CK into ./data."""
    cfg = load_config(config)
    storage = TwinStorage(cfg.paths.db_path)
    console.print("[bold cyan]Syncing public threat datasets into ./data...[/bold cyan]")
    results = sync_all(storage, nvd_results_per_page=nvd_limit)
    for src, status in results.items():
        console.print(f"  • [bold]{src}[/bold]: {status}")


@app.command()
def monitor(
    allow_lan: bool = typer.Option(False, "--allow-lan", help="Enable rate-limited RFC1918 LAN discovery."),
    config: str = typer.Option("config.yaml", help="Path to config.yaml"),
) -> None:
    """Launch the live Rich terminal dashboard (press 'q' to quit)."""
    cfg = load_config(config)
    if allow_lan:
        confirm = typer.prompt(
            "LAN discovery is OFF by default. Type 'I UNDERSTAND' to scan private RFC1918 hosts"
        )
        if confirm.strip() != "I UNDERSTAND":
            console.print("[red]Confirmation failed. Exiting.[/red]")
            raise typer.Exit(code=1)
    run_monitor(cfg, allow_lan=allow_lan)


@app.command()
def ask(
    question: str = typer.Argument(..., help="Question about the current Digital Twin."),
    config: str = typer.Option("config.yaml", help="Path to config.yaml"),
) -> None:
    """Ask the local LM Studio AI Analyst a question using computed twin facts."""
    cfg, storage, snap, graph, mitre = _get_current_twin(config)
    risks = run_monte_carlo(graph, trials=cfg.simulation.monte_carlo_trials, mitre_cache=mitre)
    risks = forecast_risks(risks, storage, alpha=cfg.prediction.ewma_alpha)

    context = {
        "host": snap.hostname,
        "os": f"{snap.os_name} {snap.os_version}",
        "listening_ports": [p.model_dump() for p in snap.listening_ports[:15]],
        "top_risks": [r.model_dump(exclude={"formula_breakdown"}) for r in risks[:8]],
    }
    llm = LMStudioClient(cfg.llm)
    console.print("[bold green]AI Analyst:[/bold green]")
    for tok in llm.stream_analysis(context, f"Answer this question: {question}"):
        console.print(tok, end="")
    console.print()


@app.command()
def whatif(
    close_port: Optional[int] = typer.Option(None, "--close-port", help="Simulate closing a listening port."),
    stop_process: Optional[str] = typer.Option(None, "--stop-process", help="Simulate stopping a process."),
    config: str = typer.Option("config.yaml", help="Path to config.yaml"),
) -> None:
    """Simulate a defensive change in the Digital Twin and show before/after risk delta."""
    if close_port is None and not stop_process:
        console.print("[red]Provide --close-port or --stop-process.[/red]")
        raise typer.Exit(code=1)

    cfg, _storage, _snap, graph, mitre = _get_current_twin(config)
    before, after = apply_whatif(
        graph,
        close_port=close_port,
        stop_process=stop_process,
        trials=cfg.simulation.monte_carlo_trials,
        mitre_cache=mitre,
    )

    before_total = sum(r.expected_impact for r in before)
    after_total = sum(r.expected_impact for r in after)
    delta = after_total - before_total

    table = Table(title="What-If Simulation Results (Simulated Only)")
    table.add_column("Metric", style="bold")
    table.add_column("Before", justify="right")
    table.add_column("After", justify="right")
    table.add_column("Delta", justify="right")

    color = "green" if delta < 0 else "yellow"
    table.add_row(
        "Total Expected Impact",
        f"{before_total:.4f}",
        f"{after_total:.4f}",
        f"[{color}]{delta:+.4f}[/{color}]",
    )
    table.add_row("Assets Modeled", str(len(before)), str(len(after)), f"{len(after) - len(before):+d}")
    console.print(table)


@app.command()
def explain(
    asset: str = typer.Argument(..., help="Asset ID, port, or name substring (e.g. '8000' or 'service:8000')."),
    config: str = typer.Option("config.yaml", help="Path to config.yaml"),
) -> None:
    """Print the exact formula and input values behind an asset's risk score."""
    cfg, _storage, _snap, graph, mitre = _get_current_twin(config)
    risks = run_monte_carlo(graph, trials=cfg.simulation.monte_carlo_trials, mitre_cache=mitre)

    matches = [r for r in risks if asset.lower() in r.asset_id.lower() or asset.lower() in r.label.lower()]
    if not matches:
        console.print(f"[red]No asset matching '{asset}' found in current twin.[/red]")
        raise typer.Exit(code=1)

    target = matches[0]
    console.print(f"\n[bold cyan]Explainability Breakdown: {target.label} ({target.asset_id})[/bold cyan]")
    for k, v in target.formula_breakdown.items():
        console.print(f"  • [bold]{k}[/bold]: {v}")


@app.command()
def report(
    config: str = typer.Option("config.yaml", help="Path to config.yaml"),
) -> None:
    """Export a Markdown report and attack-graph PNG (risky paths in red) to ./reports."""
    cfg, storage, snap, graph, mitre = _get_current_twin(config)
    risks = run_monte_carlo(graph, trials=cfg.simulation.monte_carlo_trials, mitre_cache=mitre)
    risks = forecast_risks(risks, storage, alpha=cfg.prediction.ewma_alpha)

    reports_dir = Path(cfg.paths.reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    png_path = reports_dir / f"attack_graph_{ts_tag}.png"
    md_path = reports_dir / f"risk_report_{ts_tag}.md"

    # Highlight edges in top risky paths
    risky_edges: set[tuple[str, str]] = set()
    for r in risks[:3]:
        for p in r.top_paths[:1]:
            for i in range(len(p.nodes) - 1):
                risky_edges.add((p.nodes[i], p.nodes[i + 1]))

    plt.figure(figsize=(12, 8))
    pos = nx.spring_layout(graph, seed=42)
    edge_colors = ["red" if e in risky_edges else "#999999" for e in graph.edges()]
    edge_widths = [2.5 if e in risky_edges else 1.0 for e in graph.edges()]
    nx.draw(
        graph,
        pos,
        with_labels=True,
        node_color="#4ea8de",
        node_size=900,
        font_size=7,
        edge_color=edge_colors,
        width=edge_widths,
        arrows=True,
    )
    plt.title(f"Digital Twin Attack Graph - {snap.hostname}")
    plt.tight_layout()
    plt.savefig(png_path, dpi=150)
    plt.close()

    lines = [
        f"# AI Cybersecurity Digital Twin Report ({snap.hostname})",
        f"- **Generated**: {snap.timestamp}",
        f"- **OS**: {snap.os_name} {snap.os_version}",
        f"- **Attack Graph**: `{png_path.name}`",
        "",
        "## Top Asset Risks",
        "| Asset | Probability | Criticality | Expected Impact | Trend |",
        "|---|---:|---:|---:|:---:|",
    ]
    for r in risks[:15]:
        lines.append(
            f"| {r.label} | {r.compromise_probability:.1%} | {r.criticality:.1f} ({r.criticality_source}) | {r.expected_impact:.4f} | {r.trend_direction} |"
        )
    md_path.write_text("\n".join(lines), encoding="utf-8")
    console.print(f"[green]Report exported:[/green] {md_path}")
    console.print(f"[green]Graph PNG exported:[/green] {png_path}")


if __name__ == "__main__":
    app()
