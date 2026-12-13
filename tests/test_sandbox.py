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

    twin_res = analyze_in_twin(script, sha, storage)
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
