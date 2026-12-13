"""Windows Desktop GUI for AI Cybersecurity Digital Twin & Download Sandbox."""

import queue
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, scrolledtext, ttk

from sandbox.config import load_config
from sandbox.llm import LMStudioAnalyst
from sandbox.scanner import fast_triage, scan_folder
from sandbox.storage import SandboxStorage
from sandbox.twin_sandbox import analyze_in_twin


def send_windows_notification(title: str, message: str, icon: str = "Info") -> None:
    """Show a native Windows system tray balloon notification (no extra dependencies)."""
    if sys.platform != "win32":
        return
    safe_title = title.replace("'", "''")
    safe_msg = message.replace("'", "''")[:200]
    ps_script = (
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$n = New-Object System.Windows.Forms.NotifyIcon; "
        "$n.Icon = [System.Drawing.SystemIcons]::Shield; "
        f"$n.BalloonTipIcon = '{icon}'; "
        f"$n.BalloonTipTitle = '{safe_title}'; "
        f"$n.BalloonTipText = '{safe_msg}'; "
        "$n.Visible = $true; "
        "$n.ShowBalloonTip(5000); "
        "Start-Sleep -Milliseconds 500; "
        "$n.Dispose()"
    )
    threading.Thread(
        target=lambda: subprocess.run(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
            capture_output=True,
        ),
        daemon=True,
    ).start()


class SandboxApp(tk.Tk):
    """All-in-one Windows Desktop App for Download Protection & Digital Twin."""

    def __init__(self) -> None:
        super().__init__()
        self.title("AI Cybersecurity Digital Twin & Download Sandbox")
        self.geometry("920x620")
        self.configure(bg="#1e1e2e")

        self.cfg = load_config()
        self.storage = SandboxStorage(self.cfg.paths.db_path)
        self.analyst = LMStudioAnalyst(self.cfg.llm)

        self.watching = False
        self.ui_queue: queue.Queue = queue.Queue()

        self._build_ui()
        self.after(200, self._process_queue)
        # Start auto-watching Downloads automatically on launch
        self.toggle_watch()

    def _build_ui(self) -> None:
        top = tk.Frame(self, bg="#1e1e2e", pady=10, padx=12)
        top.pack(fill=tk.X)

        self.status_lbl = tk.Label(
            top, text="Status: Starting...", fg="#a6e3a1", bg="#1e1e2e", font=("Segoe UI", 11, "bold")
        )
        self.status_lbl.pack(side=tk.LEFT)

        btn_frame = tk.Frame(top, bg="#1e1e2e")
        btn_frame.pack(side=tk.RIGHT)

        self.watch_btn = ttk.Button(btn_frame, text="Pause Auto-Watch", command=self.toggle_watch)
        self.watch_btn.pack(side=tk.LEFT, padx=4)
        ttk.Button(btn_frame, text="Scan File", command=self.scan_file_dialog).pack(side=tk.LEFT, padx=4)
        ttk.Button(btn_frame, text="Scan Folder", command=self.scan_folder_dialog).pack(side=tk.LEFT, padx=4)

        # Live Pipeline Tracker
        pipe_frame = tk.LabelFrame(
            self, text="Live Check Pipeline (Real-Time)", fg="#89b4fa", bg="#1e1e2e", font=("Segoe UI", 9, "bold"), padx=8, pady=6
        )
        pipe_frame.pack(fill=tk.X, padx=12, pady=(0, 6))

        self.pipe_file_lbl = tk.Label(pipe_frame, text="Current File: Idle", fg="#cdd6f4", bg="#1e1e2e", font=("Segoe UI", 9, "bold"))
        self.pipe_file_lbl.pack(anchor=tk.W)

        stages_row = tk.Frame(pipe_frame, bg="#1e1e2e")
        stages_row.pack(fill=tk.X, pady=(4, 0))
        self.stage_sig_lbl = tk.Label(stages_row, text="1. Digital Signature: Idle", fg="#a6adc8", bg="#313244", padx=8, pady=4)
        self.stage_sig_lbl.pack(side=tk.LEFT, padx=(0, 6))
        self.stage_sha_lbl = tk.Label(stages_row, text="2. SHA-256 Fingerprint: Idle", fg="#a6adc8", bg="#313244", padx=8, pady=4)
        self.stage_sha_lbl.pack(side=tk.LEFT, padx=(0, 6))
        self.stage_sbx_lbl = tk.Label(stages_row, text="3. Digital Twin Sandbox: Idle", fg="#a6adc8", bg="#313244", padx=8, pady=4)
        self.stage_sbx_lbl.pack(side=tk.LEFT, padx=(0, 6))
        self.stage_ai_lbl = tk.Label(stages_row, text="4. AI Analyst: Idle", fg="#a6adc8", bg="#313244", padx=8, pady=4)
        self.stage_ai_lbl.pack(side=tk.LEFT)

        # Results Table
        cols = ("file", "verdict", "reason")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=12)
        self.tree.heading("file", text="File")
        self.tree.heading("verdict", text="Verdict")
        self.tree.heading("reason", text="Details")
        self.tree.column("file", width=200)
        self.tree.column("verdict", width=110, anchor=tk.CENTER)
        self.tree.column("reason", width=560)
        self.tree.pack(fill=tk.BOTH, expand=True, padx=12, pady=6)

        # AI Analyst Panel
        ai_lbl = tk.Label(
            self, text="AI Analyst (Plain-English Explanation)", fg="#89b4fa", bg="#1e1e2e", font=("Segoe UI", 10, "bold")
        )
        ai_lbl.pack(anchor=tk.W, padx=12)

        self.ai_box = scrolledtext.ScrolledText(
            self, height=9, bg="#181825", fg="#cdd6f4", font=("Segoe UI", 10), wrap=tk.WORD
        )
        self.ai_box.pack(fill=tk.BOTH, expand=False, padx=12, pady=(2, 12))

    def _process_queue(self) -> None:
        while not self.ui_queue.empty():
            kind, payload = self.ui_queue.get()
            if kind == "row":
                self.tree.insert("", 0, values=payload)
            elif kind == "ai_clear":
                self.ai_box.delete("1.0", tk.END)
            elif kind == "ai_token":
                self.ai_box.insert(tk.END, payload)
                self.ai_box.see(tk.END)
            elif kind == "pipeline":
                file_name, sig_txt, sha_txt, sbx_txt, ai_txt = payload
                self.pipe_file_lbl.config(text=f"Current File: {file_name}")
                self.stage_sig_lbl.config(text=f"1. Digital Signature: {sig_txt}")
                self.stage_sha_lbl.config(text=f"2. SHA-256 Fingerprint: {sha_txt}")
                self.stage_sbx_lbl.config(text=f"3. Digital Twin Sandbox: {sbx_txt}")
                self.stage_ai_lbl.config(text=f"4. AI Analyst: {ai_txt}")
        self.after(150, self._process_queue)

    def toggle_watch(self) -> None:
        if not self.watching:
            self.watching = True
            self.watch_btn.config(text="Pause Auto-Watch")
            self.status_lbl.config(text="Status: Auto-Watching Downloads (Active)", fg="#a6e3a1")
            threading.Thread(target=self._watch_loop, daemon=True).start()
        else:
            self.watching = False
            self.watch_btn.config(text="Resume Auto-Watch")
            self.status_lbl.config(text="Status: Auto-Watch Paused", fg="#f9e2af")

    def _handle_file(self, path: Path, quarantine_if_unknown: bool = True, manual: bool = False) -> None:
        self.ui_queue.put(("pipeline", (path.name, "Checking...", "Checking...", "Waiting", "Waiting")))
        try:
            res = fast_triage(path, self.storage, self.cfg)
        except Exception as exc:
            self.ui_queue.put(("pipeline", (path.name, "Error", "Error", "Skipped", "Skipped")))
            self.ui_queue.put(("row", (path.name, "ERROR", str(exc))))
            return

        if res.verdict == "SKIPPED":
            if not manual:
                self.ui_queue.put(("pipeline", (path.name, "Skipped (Non-exe)", "PASSED", "Not Needed", "Skipped")))
                return
            self.ui_queue.put(("pipeline", (path.name, "Non-executable", "PASSED", "Running Twin...", "Waiting")))
            twin_res = analyze_in_twin(path, res.sha256, self.storage)
            sbx_status = f"DONE ({twin_res['verdict']})"
            self.ui_queue.put(("pipeline", (path.name, "Non-executable", "PASSED", sbx_status, "Streaming...")))
            self.ui_queue.put(("row", (path.name, twin_res["verdict"], f"{res.reason} | {twin_res['recommendation']}")))
            self.ui_queue.put(("ai_clear", None))
            facts = {"file": path.name, "size_bytes": res.size_bytes, "sha256": res.sha256, "triage": res.reason, "sandbox": twin_res}
            for tok in self.analyst.explain(facts):
                self.ui_queue.put(("ai_token", tok))
            self.ui_queue.put(("pipeline", (path.name, "Non-executable", "PASSED", sbx_status, "Done")))
            return

        if res.verdict == "SAFE":
            if not manual:
                self.ui_queue.put(("pipeline", (path.name, "PASSED (Trusted)", "PASSED (Clean)", "Not Needed", "Skipped")))
                self.ui_queue.put(("row", (path.name, "SAFE", res.reason)))
                send_windows_notification("Safe Download", f"{path.name} is verified safe.", "Info")
                return
            self.ui_queue.put(("pipeline", (path.name, "PASSED (Trusted)", "PASSED (Clean)", "Running Twin...", "Waiting")))
            twin_res = analyze_in_twin(path, res.sha256, self.storage)
            self.ui_queue.put(("pipeline", (path.name, "PASSED (Trusted)", "PASSED (Clean)", f"PASSED ({twin_res['verdict']})", "Streaming...")))
            self.ui_queue.put(("row", (path.name, "SAFE", f"{res.reason} | Entropy: {twin_res['entropy']}")))
            self.ui_queue.put(("ai_clear", None))
            facts = {"file": path.name, "sha256": res.sha256, "triage": res.reason, "sandbox": twin_res}
            for tok in self.analyst.explain(facts):
                self.ui_queue.put(("ai_token", tok))
            self.ui_queue.put(("pipeline", (path.name, "PASSED (Trusted)", "PASSED (Clean)", f"PASSED ({twin_res['verdict']})", "Done")))
            return

        target_path = path
        if quarantine_if_unknown:
            q_dir = Path(self.cfg.watcher.quarantine_dir).resolve()
            q_dir.mkdir(parents=True, exist_ok=True)
            q_path = q_dir / path.name
            try:
                shutil.move(str(path), str(q_path))
                target_path = q_path
            except Exception:
                pass

        if res.verdict == "UNSAFE":
            self.ui_queue.put(("pipeline", (path.name, "Failed", "FAILED (Malware)", "Blocked", "Explaining...")))
            self.ui_queue.put(("row", (path.name, "UNSAFE", res.reason)))
            send_windows_notification("UNSAFE FILE BLOCKED", f"{path.name}: {res.reason}", "Error")
            return

        # NEEDS_SANDBOX -> Run Digital Twin Sandbox + AI Analyst
        self.ui_queue.put(("pipeline", (path.name, f"{res.signature_status}", "Clean (Unknown)", "Running Twin...", "Waiting")))
        twin_res = analyze_in_twin(target_path, res.sha256, self.storage)
        verdict = twin_res["verdict"]
        sbx_status = "PASSED" if verdict == "LIKELY_SAFE" else f"FLAGGED ({verdict})"
        self.ui_queue.put(("pipeline", (path.name, f"{res.signature_status}", "Clean (Unknown)", sbx_status, "Streaming...")))
        self.ui_queue.put(("row", (path.name, verdict, twin_res["recommendation"])))

        icon = "Error" if verdict == "UNSAFE" else ("Warning" if verdict == "SUSPICIOUS" else "Info")
        send_windows_notification(f"Download Check: {verdict}", f"{path.name} — {twin_res['recommendation']}", icon)

        self.ui_queue.put(("ai_clear", None))
        facts = {"file": path.name, "sha256": res.sha256, "triage": res.reason, "sandbox": twin_res}
        for tok in self.analyst.explain(facts):
            self.ui_queue.put(("ai_token", tok))
        self.ui_queue.put(("pipeline", (path.name, f"{res.signature_status}", "Clean (Unknown)", sbx_status, "Done")))

    def _watch_loop(self) -> None:
        watch_dir = Path(self.cfg.watcher.watch_dir).expanduser().resolve()
        seen = {str(p) for p in watch_dir.iterdir() if p.is_file()} if watch_dir.exists() else set()
        while self.watching:
            if watch_dir.exists():
                for p in watch_dir.iterdir():
                    if not p.is_file() or str(p) in seen:
                        continue
                    if p.suffix.lower() in (".crdownload", ".part", ".tmp"):
                        continue
                    seen.add(str(p))
                    self._handle_file(p, quarantine_if_unknown=True)
            time.sleep(self.cfg.watcher.poll_interval_seconds)

    def scan_file_dialog(self) -> None:
        file_path = filedialog.askopenfilename(title="Select a file to scan")
        if file_path:
            threading.Thread(
                target=self._handle_file, args=(Path(file_path), False, True), daemon=True
            ).start()

    def scan_folder_dialog(self) -> None:
        folder_path = filedialog.askdirectory(title="Select a folder to scan")
        if folder_path:
            def _run():
                try:
                    results = scan_folder(Path(folder_path), self.storage, self.cfg)
                    if not results:
                        self.ui_queue.put(("row", (Path(folder_path).name, "SAFE", "No risky executables/scripts found in folder.")))
                        return
                    last_facts = None
                    for r in results:
                        self.ui_queue.put(("pipeline", (r.file_name, f"{r.signature_status}", "Checked", "Running Twin...", "Waiting")))
                        twin_res = analyze_in_twin(Path(r.file_path), r.sha256, self.storage)
                        verdict = "UNSAFE" if r.verdict == "UNSAFE" else twin_res["verdict"]
                        self.ui_queue.put(("pipeline", (r.file_name, f"{r.signature_status}", "Checked", verdict, "Queued")))
                        self.ui_queue.put(("row", (r.file_name, verdict, f"{twin_res['recommendation']} | SHA-256: {r.sha256[:16]}...")))
                        if verdict in ("UNSAFE", "SUSPICIOUS") or last_facts is None:
                            last_facts = {"file": r.file_name, "sha256": r.sha256, "triage": r.reason, "sandbox": twin_res}

                    if last_facts:
                        self.ui_queue.put(("pipeline", (last_facts["file"], "Done", "Done", "Done", "Streaming...")))
                        self.ui_queue.put(("ai_clear", None))
                        for tok in self.analyst.explain(last_facts):
                            self.ui_queue.put(("ai_token", tok))
                        self.ui_queue.put(("pipeline", (last_facts["file"], "Done", "Done", "Done", "Done")))
                except Exception as exc:
                    self.ui_queue.put(("row", (Path(folder_path).name, "ERROR", str(exc))))
            threading.Thread(target=_run, daemon=True).start()


def main() -> None:
    app = SandboxApp()
    app.mainloop()


if __name__ == "__main__":
    main()
