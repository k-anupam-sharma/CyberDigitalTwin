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
from sandbox.twin_sandbox import RUNNABLE_WSB_EXTENSIONS, analyze_in_twin

STAGE_COLORS = {
    "idle": ("#313244", "#a6adc8", ""),
    "active": ("#1e3a5f", "#89b4fa", "▶ "),
    "ok": ("#1b4332", "#a6e3a1", "✓ "),
    "warn": ("#4a3b14", "#f9e2af", "! "),
    "fail": ("#4c1d24", "#f38ba8", "✕ "),
}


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
        self.geometry("960x650")
        self.configure(bg="#1e1e2e")

        self.cfg = load_config()
        self.storage = SandboxStorage(self.cfg.paths.db_path)
        self.analyst = LMStudioAnalyst(self.cfg.llm)

        self.watching = False
        self.ui_queue: queue.Queue = queue.Queue()

        self._build_ui()
        self.after(100, self._process_queue)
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

        self.pipe_file_lbl = tk.Label(pipe_frame, text="Current Target: Idle", fg="#cdd6f4", bg="#1e1e2e", font=("Segoe UI", 9, "bold"))
        self.pipe_file_lbl.pack(anchor=tk.W)

        stages_row = tk.Frame(pipe_frame, bg="#1e1e2e")
        stages_row.pack(fill=tk.X, pady=(4, 4))
        self.stage_sig_lbl = tk.Label(stages_row, text="1. Digital Signature: Idle", fg="#a6adc8", bg="#313244", padx=8, pady=4, font=("Segoe UI", 9))
        self.stage_sig_lbl.pack(side=tk.LEFT, padx=(0, 6))
        self.stage_sha_lbl = tk.Label(stages_row, text="2. SHA-256 Fingerprint: Idle", fg="#a6adc8", bg="#313244", padx=8, pady=4, font=("Segoe UI", 9))
        self.stage_sha_lbl.pack(side=tk.LEFT, padx=(0, 6))
        self.stage_sbx_lbl = tk.Label(stages_row, text="3. Digital Twin / WSB: Idle", fg="#a6adc8", bg="#313244", padx=8, pady=4, font=("Segoe UI", 9))
        self.stage_sbx_lbl.pack(side=tk.LEFT, padx=(0, 6))
        self.stage_ai_lbl = tk.Label(stages_row, text="4. AI Analyst: Idle", fg="#a6adc8", bg="#313244", padx=8, pady=4, font=("Segoe UI", 9))
        self.stage_ai_lbl.pack(side=tk.LEFT)

        self.stage_labels = {
            "sig": self.stage_sig_lbl,
            "sha": self.stage_sha_lbl,
            "sbx": self.stage_sbx_lbl,
            "ai": self.stage_ai_lbl,
        }
        self.stage_titles = {
            "sig": "1. Digital Signature",
            "sha": "2. SHA-256 Fingerprint",
            "sbx": "3. Digital Twin / WSB",
            "ai": "4. AI Analyst",
        }

        self.pipe_detail_lbl = tk.Label(
            pipe_frame, text="Live Step: Waiting for downloads or manual scan...", fg="#94e2d5", bg="#1e1e2e", font=("Segoe UI", 8)
        )
        self.pipe_detail_lbl.pack(anchor=tk.W)

        # Results Table
        cols = ("file", "verdict", "reason")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=12)
        self.tree.heading("file", text="File")
        self.tree.heading("verdict", text="Verdict")
        self.tree.heading("reason", text="Details")
        self.tree.column("file", width=200)
        self.tree.column("verdict", width=110, anchor=tk.CENTER)
        self.tree.column("reason", width=600)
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

    def _apply_stage(self, key: str, status_text: str, state: str) -> None:
        lbl = self.stage_labels.get(key)
        title = self.stage_titles.get(key)
        if not lbl or not title:
            return
        bg, fg, prefix = STAGE_COLORS.get(state, STAGE_COLORS["idle"])
        lbl.config(text=f"{prefix}{title}: {status_text}", bg=bg, fg=fg)

    def _progress_cb(self, stage: str, text: str, state: str = "active") -> None:
        if stage == "detail":
            self.ui_queue.put(("pipe_detail", text))
        elif stage in self.stage_labels:
            self.ui_queue.put(("stage", (stage, text, state)))
            if state == "active":
                self.ui_queue.put(("pipe_detail", f"{self.stage_titles[stage]} — {text}"))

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
            elif kind == "pipe_target":
                self.pipe_file_lbl.config(text=f"Current Target: {payload}")
            elif kind == "pipe_detail":
                self.pipe_detail_lbl.config(text=f"Live Step: {payload}")
            elif kind == "stage":
                key, status_text, state = payload
                self._apply_stage(key, status_text, state)
            elif kind == "stage_reset":
                self.pipe_file_lbl.config(text=f"Current Target: {payload}")
                for k in self.stage_labels:
                    self._apply_stage(k, "Waiting", "idle")
                self.pipe_detail_lbl.config(text=f"Live Step: Starting inspection for {payload}...")
        self.after(100, self._process_queue)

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

    def _stream_ai_explanation(self, facts: dict) -> None:
        self._progress_cb("ai", "Connecting to LM Studio...", "active")
        self.ui_queue.put(("ai_clear", None))
        chunks: list[str] = []
        for idx, tok in enumerate(self.analyst.explain(facts)):
            if idx == 0:
                self._progress_cb("ai", "Streaming explanation...", "active")
            chunks.append(tok)
            self.ui_queue.put(("ai_token", tok))
        full = "".join(chunks).lower()
        if "offline" in full or "timed out" in full or "not reach" in full or "no chat model" in full:
            self._progress_cb("ai", "Offline / Unavailable", "warn")
        else:
            self._progress_cb("ai", "Done", "ok")

    def _handle_file(self, path: Path, quarantine_if_unknown: bool = True, manual: bool = False) -> None:
        self.ui_queue.put(("stage_reset", path.name))
        try:
            res = fast_triage(path, self.storage, self.cfg, progress_cb=self._progress_cb)
        except Exception as exc:
            self._progress_cb("sig", "Error", "fail")
            self._progress_cb("sha", "Error", "fail")
            self._progress_cb("sbx", "Skipped", "idle")
            self._progress_cb("ai", "Skipped", "idle")
            self._progress_cb("detail", f"Scan error: {exc}", "fail")
            self.ui_queue.put(("row", (path.name, "ERROR", str(exc))))
            return

        if res.verdict == "SKIPPED":
            if not manual:
                self._progress_cb("sbx", "Not Needed", "idle")
                self._progress_cb("ai", "Skipped", "idle")
                self._progress_cb("detail", f"Skipped harmless file ({path.suffix or 'unknown'})", "idle")
                return
            twin_res = analyze_in_twin(
                path,
                res.sha256,
                self.storage,
                auto_launch_wsb=self.cfg.windows_sandbox.enabled,
                wsb_timeout_seconds=self.cfg.windows_sandbox.timeout_seconds,
                wsb_observation_seconds=self.cfg.windows_sandbox.observation_seconds,
                wsb_auto_close=self.cfg.windows_sandbox.auto_close,
                progress_cb=self._progress_cb,
            )
            self.ui_queue.put(("row", (path.name, twin_res["verdict"], f"{res.reason} | {twin_res['recommendation']}")))
            facts = {"file": path.name, "size_bytes": res.size_bytes, "sha256": res.sha256, "triage": res.reason, "sandbox": twin_res}
            self._stream_ai_explanation(facts)
            self._progress_cb("detail", f"Completed scan for {path.name}: {twin_res['verdict']}", "ok")
            return

        if res.verdict == "SAFE":
            if not manual:
                self._progress_cb("sbx", "Not Needed", "idle")
                self._progress_cb("ai", "Skipped", "idle")
                self._progress_cb("detail", f"Verified SAFE: {res.reason}", "ok")
                self.ui_queue.put(("row", (path.name, "SAFE", res.reason)))
                send_windows_notification("Safe Download", f"{path.name} is verified safe.", "Info")
                return
            twin_res = analyze_in_twin(
                path,
                res.sha256,
                self.storage,
                auto_launch_wsb=False,
                progress_cb=self._progress_cb,
            )
            self.ui_queue.put(("row", (path.name, "SAFE", f"{res.reason} | Entropy: {twin_res['entropy']}")))
            facts = {"file": path.name, "sha256": res.sha256, "triage": res.reason, "sandbox": twin_res}
            self._stream_ai_explanation(facts)
            self._progress_cb("detail", f"Completed scan for {path.name}: SAFE", "ok")
            return

        target_path = path
        if quarantine_if_unknown:
            self._progress_cb("detail", f"Moving {path.name} to quarantine before testing...", "active")
            q_dir = Path(self.cfg.watcher.quarantine_dir).resolve()
            q_dir.mkdir(parents=True, exist_ok=True)
            q_path = q_dir / path.name
            try:
                shutil.move(str(path), str(q_path))
                target_path = q_path
            except Exception:
                pass

        if res.verdict == "UNSAFE":
            self._progress_cb("sbx", "Blocked (Known Malware)", "fail")
            self.ui_queue.put(("row", (path.name, "UNSAFE", res.reason)))
            send_windows_notification("UNSAFE FILE BLOCKED", f"{path.name}: {res.reason}", "Error")
            facts = {"file": path.name, "sha256": res.sha256, "triage": res.reason}
            self._stream_ai_explanation(facts)
            self._progress_cb("detail", f"Blocked {path.name}: {res.reason}", "fail")
            return

        # NEEDS_SANDBOX -> Run Digital Twin Sandbox + Automated Windows Sandbox + AI Analyst
        twin_res = analyze_in_twin(
            target_path,
            res.sha256,
            self.storage,
            auto_launch_wsb=self.cfg.windows_sandbox.enabled,
            wsb_timeout_seconds=self.cfg.windows_sandbox.timeout_seconds,
            wsb_observation_seconds=self.cfg.windows_sandbox.observation_seconds,
            wsb_auto_close=self.cfg.windows_sandbox.auto_close,
            progress_cb=self._progress_cb,
        )
        verdict = twin_res["verdict"]
        self.ui_queue.put(("row", (path.name, verdict, twin_res["recommendation"])))

        icon = "Error" if verdict == "UNSAFE" else ("Warning" if verdict == "SUSPICIOUS" else "Info")
        send_windows_notification(f"Download Check: {verdict}", f"{path.name} — {twin_res['recommendation']}", icon)

        facts = {"file": path.name, "sha256": res.sha256, "triage": res.reason, "sandbox": twin_res}
        self._stream_ai_explanation(facts)
        self._progress_cb("detail", f"Completed scan for {path.name}: {verdict}", "ok")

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
            def _run() -> None:
                folder = Path(folder_path)
                self.ui_queue.put(("stage_reset", f"Folder: {folder.name}"))
                self._progress_cb("sig", "Scanning folder...", "active")
                self._progress_cb("sha", "Hashing files...", "active")

                def _on_folder_progress(done: int, total: int, fname: str, verdict_lbl: str) -> None:
                    self.ui_queue.put(("pipe_target", f"Folder [{folder.name}] — Fast Triage {done}/{total}"))
                    self.ui_queue.put(("pipe_detail", f"Checking ({done}/{total}): {fname} -> {verdict_lbl}"))

                try:
                    results = scan_folder(folder, self.storage, self.cfg, progress_cb=_on_folder_progress)
                    if not results:
                        self._progress_cb("sig", "No risky files", "ok")
                        self._progress_cb("sha", "Done", "ok")
                        self._progress_cb("sbx", "Not Needed", "idle")
                        self._progress_cb("ai", "Skipped", "idle")
                        self._progress_cb("detail", f"Folder {folder.name}: no risky executables or scripts found.", "ok")
                        self.ui_queue.put(("row", (folder.name, "SAFE", "No risky executables/scripts found in folder.")))
                        return

                    last_facts = None
                    needs_sandbox = [r for r in results if r.verdict == "NEEDS_SANDBOX"]
                    # Prioritize runnable files (EXEs, MSIs, scripts) over DLLs for automated Windows Sandbox
                    needs_sandbox.sort(
                        key=lambda r: 0 if Path(r.file_path).suffix.lower() in RUNNABLE_WSB_EXTENSIONS else 1
                    )
                    wsb_budget = 5 if self.cfg.windows_sandbox.enabled else 0
                    wsb_used = 0
                    total_items = len(results)

                    for idx, r in enumerate(results, start=1):
                        self.ui_queue.put(("pipe_target", f"Folder [{folder.name}] ({idx}/{total_items}): {r.file_name}"))
                        if r.verdict == "SAFE":
                            self._progress_cb("sig", f"Valid ({r.publisher or 'Cached'})", "ok")
                            self._progress_cb("sha", "Clean", "ok")
                            self._progress_cb("sbx", "Skipped (Signed)", "idle")
                            self._progress_cb("detail", f"[{idx}/{total_items}] {r.file_name} verified SAFE.", "ok")
                            self.ui_queue.put(("row", (r.file_name, "SAFE", r.reason)))
                            if last_facts is None:
                                last_facts = {"file": r.file_name, "sha256": r.sha256, "triage": r.reason}
                            continue
                        if r.verdict == "UNSAFE":
                            self._progress_cb("sig", "Blocked", "fail")
                            self._progress_cb("sha", "FAILED (Known Malware)", "fail")
                            self._progress_cb("sbx", "Blocked", "fail")
                            self._progress_cb("detail", f"[{idx}/{total_items}] {r.file_name} blocked as UNSAFE.", "fail")
                            self.ui_queue.put(("row", (r.file_name, "UNSAFE", r.reason)))
                            last_facts = {"file": r.file_name, "sha256": r.sha256, "triage": r.reason}
                            continue

                        self._progress_cb("sig", f"{r.signature_status} ({r.publisher or 'Unsigned'})", "warn")
                        self._progress_cb("sha", "Clean (Unknown)", "ok")
                        is_runnable = Path(r.file_path).suffix.lower() in RUNNABLE_WSB_EXTENSIONS
                        launch_wsb_now = is_runnable and wsb_used < wsb_budget
                        if launch_wsb_now:
                            wsb_used += 1

                        twin_res = analyze_in_twin(
                            Path(r.file_path),
                            r.sha256,
                            self.storage,
                            auto_launch_wsb=launch_wsb_now,
                            wsb_timeout_seconds=self.cfg.windows_sandbox.timeout_seconds,
                            wsb_observation_seconds=self.cfg.windows_sandbox.observation_seconds,
                            wsb_auto_close=self.cfg.windows_sandbox.auto_close,
                            progress_cb=self._progress_cb,
                        )
                        verdict = twin_res["verdict"]
                        self.ui_queue.put(("row", (r.file_name, verdict, f"{twin_res['recommendation']} | SHA-256: {r.sha256[:16]}...")))
                        if verdict in ("UNSAFE", "SUSPICIOUS") or last_facts is None or twin_res.get("windows_sandbox_launched"):
                            last_facts = {"file": r.file_name, "sha256": r.sha256, "triage": r.reason, "sandbox": twin_res}

                    if last_facts:
                        self.ui_queue.put(("pipe_target", f"Folder [{folder.name}] — AI Summary ({last_facts['file']})"))
                        self._stream_ai_explanation(last_facts)
                        self._progress_cb("detail", f"Folder scan complete for {folder.name} ({total_items} risky files checked).", "ok")
                except Exception as exc:
                    self._progress_cb("detail", f"Folder scan error: {exc}", "fail")
                    self.ui_queue.put(("row", (folder.name, "ERROR", str(exc))))
            threading.Thread(target=_run, daemon=True).start()


def main() -> None:
    app = SandboxApp()
    app.mainloop()


if __name__ == "__main__":
    main()
