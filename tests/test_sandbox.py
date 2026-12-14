"""Pytest suite for the Download Sandbox & Digital Twin."""

from pathlib import Path

from sandbox.config import SandboxConfig
from sandbox.scanner import compute_sha256, fast_triage, scan_folder
from sandbox.storage import SandboxStorage
from sandbox.twin_sandbox import analyze_in_twin


def test_skip_harmless_extension(tmp_path: Path):
    storage = SandboxStorage(tmp_path / "test.db")
    cfg = SandboxConfig()
    img = tmp_path / "photo.jpg"
    img.write_bytes(b"fake-jpg-data")

    res = fast_triage(img, storage, cfg)
    assert res.verdict == "SKIPPED"


def test_known_bad_hash_blocked(tmp_path: Path):
    storage = SandboxStorage(tmp_path / "test.db")
    cfg = SandboxConfig()
    exe = tmp_path / "bad.exe"
    exe.write_bytes(b"evil-payload-bytes")
    sha = compute_sha256(exe)
    storage.add_bad_hash(sha, "TestFeed", "Known test malware")

    res = fast_triage(exe, storage, cfg)
    assert res.verdict == "UNSAFE"
    assert res.sha256 == sha


def test_twin_sandbox_detects_indicators_and_learns(tmp_path: Path):
    storage = SandboxStorage(tmp_path / "test.db")
    script = tmp_path / "suspicious.ps1"
    script.write_bytes(b"powershell -enc AAA; Invoke-Expression $x; VirtualAlloc")
    sha = compute_sha256(script)

    twin_res = analyze_in_twin(script, sha, storage, auto_launch_wsb=False)
    assert twin_res["verdict"] == "UNSAFE"
    # Self-learning: hash should now be in bad_hashes
    assert storage.is_bad_hash(sha) is not None


def test_parallel_folder_scan_uses_cache(tmp_path: Path):
    storage = SandboxStorage(tmp_path / "test.db")
    cfg = SandboxConfig()
    f1 = tmp_path / "app.exe"
    f1.write_bytes(b"hello")
    f2 = tmp_path / "notes.txt"
    f2.write_text("harmless")

    r1 = scan_folder(tmp_path, storage, cfg)
    assert len(r1) == 1
    assert r1[0].file_name == "app.exe"


def test_docx_macro_detection(tmp_path: Path):
    import zipfile

    storage = SandboxStorage(tmp_path / "test.db")
    clean_docx = tmp_path / "clean.docx"
    with zipfile.ZipFile(clean_docx, "w") as zf:
        zf.writestr("word/document.xml", "<w:document>Hello</w:document>")
    res_clean = analyze_in_twin(clean_docx, compute_sha256(clean_docx), storage, auto_launch_wsb=False)
    assert res_clean["verdict"] == "SAFE"

    macro_docx = tmp_path / "evil.docx"
    with zipfile.ZipFile(macro_docx, "w") as zf:
        zf.writestr("word/vbaProject.bin", b"macro-bytes")
    res_macro = analyze_in_twin(macro_docx, compute_sha256(macro_docx), storage, auto_launch_wsb=False)
    assert res_macro["verdict"] == "SUSPICIOUS"
    assert any("VBA Macro" in i for i in res_macro["indicators"])


def test_valid_signature_from_any_trusted_ca_is_safe(tmp_path: Path, monkeypatch):
    import sandbox.scanner as scanner

    storage = SandboxStorage(tmp_path / "test.db")
    cfg = SandboxConfig()
    exe = tmp_path / "LM-Studio-Setup.exe"
    exe.write_bytes(b"MZ-signed-installer-payload")

    monkeypatch.setattr(scanner, "check_signature", lambda _p: ("Valid", "Element Labs, Inc."))
    res = fast_triage(exe, storage, cfg)
    assert res.verdict == "SAFE"
    assert res.publisher == "Element Labs, Inc."


def test_high_entropy_installer_not_marked_unsafe_statically(tmp_path: Path):
    import os

    storage = SandboxStorage(tmp_path / "test.db")
    installer = tmp_path / "app_setup.exe"
    # High-entropy payload + benign installer/CRT strings should NOT auto-poison bad_hashes
    installer.write_bytes(os.urandom(64 * 1024) + b"RegSetValue IsDebuggerPresent VirtualAlloc")
    sha = compute_sha256(installer)

    res = analyze_in_twin(installer, sha, storage, auto_launch_wsb=False)
    assert res["verdict"] == "SUSPICIOUS"
    assert storage.is_bad_hash(sha) is None


def test_windows_sandbox_dynamic_verdict_override(tmp_path: Path, monkeypatch):
    import os
    import sandbox.twin_sandbox as ts

    storage = SandboxStorage(tmp_path / "test.db")
    monkeypatch.setattr(ts, "windows_sandbox_available", lambda: True)

    # Case 1: Dynamic WSB test clears a suspicious static installer as SAFE
    safe_exe = tmp_path / "legit_setup.exe"
    safe_exe.write_bytes(os.urandom(32 * 1024) + b"RegSetValue")
    safe_sha = compute_sha256(safe_exe)
    monkeypatch.setattr(
        ts,
        "run_windows_sandbox_test",
        lambda *_args, **_kwargs: {
            "launched": True,
            "completed": True,
            "verdict": "SAFE",
            "high_risk_findings": [],
            "medium_risk_findings": [],
            "canary_intact": True,
            "duration_seconds": 18.2,
        },
    )
    res_safe = analyze_in_twin(safe_exe, safe_sha, storage, auto_launch_wsb=True)
    assert res_safe["verdict"] == "SAFE"
    assert res_safe["windows_sandbox_launched"] is True
    assert storage.is_bad_hash(safe_sha) is None

    # Case 2: Dynamic WSB test catches ransomware/malware behavior -> UNSAFE & learned
    evil_exe = tmp_path / "dropper.exe"
    evil_exe.write_bytes(os.urandom(32 * 1024) + b"RegSetValue")
    evil_sha = compute_sha256(evil_exe)
    monkeypatch.setattr(
        ts,
        "run_windows_sandbox_test",
        lambda *_args, **_kwargs: {
            "launched": True,
            "completed": True,
            "verdict": "UNSAFE",
            "high_risk_findings": ["Canary file modified/encrypted"],
            "medium_risk_findings": [],
            "canary_intact": False,
            "duration_seconds": 16.0,
        },
    )
    res_evil = analyze_in_twin(evil_exe, evil_sha, storage, auto_launch_wsb=True)
    assert res_evil["verdict"] == "UNSAFE"
    bad = storage.is_bad_hash(evil_sha)
    assert bad is not None
    assert bad["source"] == "WindowsSandbox-Dynamic"


def test_wsb_xml_and_powershell_runner_syntax(tmp_path: Path):
    import subprocess
    import sys
    from sandbox.twin_sandbox import WSB_RUNNER_PS1, _build_wsb_xml

    xml = _build_wsb_xml(tmp_path, tmp_path / "exchange")
    assert "<LogonCommand>" in xml
    assert "run_test.ps1" in xml
    assert "<ReadOnly>true</ReadOnly>" in xml
    assert "<ReadOnly>false</ReadOnly>" in xml

    ps_file = tmp_path / "run_test.ps1"
    ps_file.write_text(WSB_RUNNER_PS1, encoding="utf-8-sig")
    if sys.platform == "win32":
        cmd = (
            "$errs = $null; "
            f"[void][System.Management.Automation.Language.Parser]::ParseFile('{ps_file}', [ref]$null, [ref]$errs); "
            "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_ }; exit 1 }"
        )
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr


def test_llm_detect_loaded_model_from_v0_api(monkeypatch):
    from sandbox.config import LLMConfig
    from sandbox.llm import LMStudioAnalyst

    class FakeResp:
        def __init__(self, status_code: int, body: dict):
            self.status_code = status_code
            self._body = body

        def json(self):
            return self._body

        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError(f"HTTP {self.status_code}")

    class FakeClient:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url: str):
            if url.endswith("/api/v0/models"):
                return FakeResp(
                    200,
                    {
                        "data": [
                            {"id": "unloaded-vlm", "type": "vlm", "state": "not-loaded"},
                            {"id": "embed-model", "type": "embeddings", "state": "loaded"},
                            {"id": "active-llm", "type": "llm", "state": "loaded"},
                        ]
                    },
                )
            raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr("sandbox.llm.httpx.Client", FakeClient)
    analyst = LMStudioAnalyst(LLMConfig())
    assert analyst.detect_model() == "active-llm"


def test_zip_with_js_files_not_marked_unsafe(tmp_path: Path):
    import zipfile

    storage = SandboxStorage(tmp_path / "test.db")
    ext_zip = tmp_path / "extension.zip"
    with zipfile.ZipFile(ext_zip, "w") as zf:
        zf.writestr("background.js", "console.log('bg');")
        zf.writestr("content.js", "console.log('ct');")
        zf.writestr("popup.js", "console.log('pp');")

    sha = compute_sha256(ext_zip)
    res = analyze_in_twin(ext_zip, sha, storage, auto_launch_wsb=False)
    assert res["verdict"] == "SAFE"
    assert storage.is_bad_hash(sha) is None
    assert len(res["archive_notes"]) == 3


def test_unsigned_clean_exe_triggers_windows_sandbox(tmp_path: Path, monkeypatch):
    import sandbox.twin_sandbox as ts

    storage = SandboxStorage(tmp_path / "test.db")
    exe = tmp_path / "unsigned_tool.exe"
    exe.write_bytes(b"MZ" + b"\x00" * 4096)
    sha = compute_sha256(exe)

    called = {"count": 0}

    def fake_wsb(path, **_kwargs):
        called["count"] += 1
        return {
            "launched": True,
            "completed": True,
            "verdict": "SAFE",
            "high_risk_findings": [],
            "medium_risk_findings": [],
            "canary_intact": True,
            "duration_seconds": 12.0,
        }

    monkeypatch.setattr(ts, "windows_sandbox_available", lambda: True)
    monkeypatch.setattr(ts, "run_windows_sandbox_test", fake_wsb)

    res = analyze_in_twin(exe, sha, storage, auto_launch_wsb=True)
    assert called["count"] == 1
    assert res["windows_sandbox_launched"] is True
    assert res["verdict"] == "SAFE"


def test_live_progress_callbacks_fire(tmp_path: Path):
    storage = SandboxStorage(tmp_path / "test.db")
    cfg = SandboxConfig()
    scan_dir = tmp_path / "scan_target"
    scan_dir.mkdir()
    exe = scan_dir / "sample.exe"
    exe.write_bytes(b"MZ-test-binary")

    events: list[tuple[str, str, str]] = []
    res = fast_triage(exe, storage, cfg, progress_cb=lambda s, t, st: events.append((s, t, st)))
    stages_seen = {e[0] for e in events}
    assert "sha" in stages_seen
    assert "sig" in stages_seen
    assert res.verdict == "NEEDS_SANDBOX"

    twin_events: list[tuple[str, str, str]] = []
    analyze_in_twin(
        exe,
        res.sha256,
        storage,
        auto_launch_wsb=False,
        progress_cb=lambda s, t, st: twin_events.append((s, t, st)),
    )
    assert any(e[0] == "sbx" and e[2] == "active" for e in twin_events)
    assert any(e[0] == "sbx" and e[2] in ("ok", "warn", "fail") for e in twin_events)

    folder_events: list[tuple[int, int, str, str]] = []
    scan_folder(scan_dir, storage, cfg, progress_cb=lambda d, tot, fn, v: folder_events.append((d, tot, fn, v)))
    assert folder_events[0][0] == 0
    assert folder_events[-1][0] == folder_events[-1][1] == 1
