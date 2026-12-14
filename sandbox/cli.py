"""Typer CLI for the AI Cybersecurity Digital Twin / Download Sandbox."""

import shutil
import time
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sandbox.config import load_config
from sandbox.feeds import sync_bad_hashes
from sandbox.llm import LMStudioAnalyst
from sandbox.scanner import fast_triage, scan_folder
from sandbox.storage import SandboxStorage
from sandbox.twin_sandbox import RUNNABLE_WSB_EXTENSIONS, analyze_in_twin

app = typer.Typer(help="AI Cybersecurity Digital Twin / Download Sandbox")
console = Console()


@app.command()
def sync(config: str = typer.Option("config.yaml", help="Path to config.yaml")) -> None:
    """Download known malware SHA-256 hashes (MalwareBazaar) for offline checking."""
    cfg = load_config(config)
    storage = SandboxStorage(cfg.paths.db_path)
    console.print("[bold cyan]Syncing Bad Monster List (MalwareBazaar)...[/bold cyan]")
    status = sync_bad_hashes(storage)
    console.print(f"  • MalwareBazaar: {status}")
    console.print(f"  • Total cached bad hashes: {storage.count_bad_hashes()}")


@app.command()
def scan(
    target: str = typer.Argument(..., help="File or folder path to scan."),
    config: str = typer.Option("config.yaml", help="Path to config.yaml"),
) -> None:
    """Scan a file or folder (Fast Check -> Digital Twin Sandbox -> AI Analyst)."""
    cfg = load_config(config)
    storage = SandboxStorage(cfg.paths.db_path)
    analyst = LMStudioAnalyst(cfg.llm)
    path = Path(target).expanduser().resolve()

    if not path.exists():
        console.print(f"[red]Path not found:[/red] {path}")
        raise typer.Exit(code=1)

    if path.is_file():
        results = [fast_triage(path, storage, cfg)]
    else:
        console.print(f"[cyan]Scanning folder in parallel:[/cyan] {path}")
        results = scan_folder(path, storage, cfg)

    table = Table(title="Scan Results")
    table.add_column("File", style="bold")
    table.add_column("Verdict")
    table.add_column("Signature / Publisher")
    table.add_column("Reason")

    sandbox_targets = []
    for r in results:
        color = "green" if r.verdict == "SAFE" else ("red" if r.verdict == "UNSAFE" else "yellow")
        sig = f"{r.signature_status} ({r.publisher or 'None'})"
        table.add_row(r.file_name, f"[{color}]{r.verdict}[/{color}]", sig, r.reason)
        if r.verdict == "NEEDS_SANDBOX":
            sandbox_targets.append(r)

    console.print(table)

    wsb_budget = 5 if cfg.windows_sandbox.enabled else 0
    wsb_used = 0
    sandbox_targets.sort(
        key=lambda r: 0 if Path(r.file_path).suffix.lower() in RUNNABLE_WSB_EXTENSIONS else 1
    )
    for r in sandbox_targets:
        console.print(f"\n[bold yellow]Running Digital Twin Sandbox on:[/bold yellow] {r.file_name}")
        is_runnable = Path(r.file_path).suffix.lower() in RUNNABLE_WSB_EXTENSIONS
        launch_wsb_now = is_runnable and wsb_used < wsb_budget
        if launch_wsb_now:
            wsb_used += 1
        twin_res = analyze_in_twin(
            Path(r.file_path),
            r.sha256,
            storage,
            auto_launch_wsb=launch_wsb_now,
            wsb_timeout_seconds=cfg.windows_sandbox.timeout_seconds,
            wsb_observation_seconds=cfg.windows_sandbox.observation_seconds,
            wsb_auto_close=cfg.windows_sandbox.auto_close,
        )
        wsb_info = ""
        wsb_res = twin_res.get("windows_sandbox_result")
        if wsb_res and wsb_res.get("completed"):
            wsb_info = (
                f"\nWindows Sandbox: {wsb_res.get('verdict')} "
                f"(Canaries intact: {wsb_res.get('canary_intact')}, "
                f"Spawned procs: {len(wsb_res.get('spawned_processes') or [])}, "
                f"Duration: {wsb_res.get('duration_seconds')}s)"
            )
        console.print(
            Panel(
                f"Verdict: [bold]{twin_res['verdict']}[/bold]\n"
                f"Entropy: {twin_res['entropy']} | Indicators: {twin_res['indicators'] or 'None'}\n"
                f"Recommendation: {twin_res['recommendation']}{wsb_info}",
                title=f"Digital Twin Result: {r.file_name}",
                border_style="magenta",
            )
        )
        console.print("[bold green]AI Analyst:[/bold green]")
        facts = {"file": r.file_name, "sha256": r.sha256, "triage": r.reason, "sandbox": twin_res}
        for tok in analyst.explain(facts):
            console.print(tok, end="")
        console.print("\n")


@app.command()
def watch(
    watch_dir: str = typer.Option(None, "--dir", help="Folder to watch (defaults to ~/Downloads)."),
    config: str = typer.Option("config.yaml", help="Path to config.yaml"),
) -> None:
    """Watch Downloads in real time, quarantine new risky files, and test them."""
    cfg = load_config(config)
    storage = SandboxStorage(cfg.paths.db_path)
    analyst = LMStudioAnalyst(cfg.llm)

    target_dir = Path(watch_dir or cfg.watcher.watch_dir).expanduser().resolve()
    quarantine_dir = Path(cfg.watcher.quarantine_dir).resolve()
    quarantine_dir.mkdir(parents=True, exist_ok=True)

    console.print(f"[bold green]Watching:[/bold green] {target_dir}")
    console.print(f"[bold yellow]Quarantine:[/bold yellow] {quarantine_dir}")
    console.print("Press Ctrl+C to stop.\n")

    seen: set[str] = {str(p) for p in target_dir.iterdir() if p.is_file()}

    try:
        while True:
            for p in target_dir.iterdir():
                if not p.is_file() or str(p) in seen:
                    continue
                # Skip partial browser downloads
                if p.suffix.lower() in (".crdownload", ".part", ".tmp"):
                    continue
                seen.add(str(p))

                res = fast_triage(p, storage, cfg)
                if res.verdict == "SKIPPED":
                    continue
                if res.verdict == "SAFE":
                    console.print(f"[green][SAFE][/green] {p.name} — {res.reason}")
                    continue

                # Move unknown or unsafe file to quarantine before user runs it
                q_path = quarantine_dir / p.name
                try:
                    shutil.move(str(p), str(q_path))
                except Exception:
                    q_path = p

                if res.verdict == "UNSAFE":
                    console.print(f"[bold red][BLOCKED -> QUARANTINE][/bold red] {p.name} — {res.reason}")
                else:
                    console.print(f"[yellow][QUARANTINED -> TESTING IN TWIN][/yellow] {p.name}")
                    twin_res = analyze_in_twin(
                        q_path,
                        res.sha256,
                        storage,
                        auto_launch_wsb=cfg.windows_sandbox.enabled,
                        wsb_timeout_seconds=cfg.windows_sandbox.timeout_seconds,
                        wsb_observation_seconds=cfg.windows_sandbox.observation_seconds,
                        wsb_auto_close=cfg.windows_sandbox.auto_close,
                    )
                    console.print(f"  Twin Verdict: [bold]{twin_res['verdict']}[/bold] — {twin_res['recommendation']}")
                    facts = {"file": p.name, "sha256": res.sha256, "triage": res.reason, "sandbox": twin_res}
                    console.print("  [green]AI Analyst:[/green] ", end="")
                    for tok in analyst.explain(facts):
                        console.print(tok, end="")
                    console.print()

            time.sleep(cfg.watcher.poll_interval_seconds)
    except KeyboardInterrupt:
        console.print("\n[cyan]Watcher stopped.[/cyan]")


@app.command()
def allow(sha256: str = typer.Argument(..., help="SHA-256 hash to trust.")) -> None:
    """Mark a SHA-256 hash as trusted."""
    cfg = load_config()
    SandboxStorage(cfg.paths.db_path).add_trusted_hash(sha256)
    console.print(f"[green]Trusted:[/green] {sha256}")


@app.command()
def block(sha256: str = typer.Argument(..., help="SHA-256 hash to block.")) -> None:
    """Add a SHA-256 hash to the local Bad Monster List."""
    cfg = load_config()
    SandboxStorage(cfg.paths.db_path).add_bad_hash(sha256, "User", "Manually blocked")
    console.print(f"[red]Blocked:[/red] {sha256}")


if __name__ == "__main__":
    app()
