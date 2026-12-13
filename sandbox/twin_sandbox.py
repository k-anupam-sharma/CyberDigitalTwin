"""Digital Twin / Sandbox analyzer for unknown, office, archive, and executable files."""

import math
import shutil
import subprocess
import tempfile
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

from sandbox.storage import SandboxStorage

SUSPICIOUS_INDICATORS = [
    b"VirtualAlloc",
    b"WriteProcessMemory",
    b"CreateRemoteThread",
    b"IsDebuggerPresent",
    b"Invoke-Expression",
    b"FromBase64String",
    b"powershell -enc",
    b"RegSetValue",
    b"CurrentVersion\\Run",
    b"cmd.exe /c",
]

ARCHIVE_EXTENSIONS = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".zip"}
EMBEDDED_RISK_EXTS = (".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".dll", ".scr")


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def windows_sandbox_available() -> bool:
    return shutil.which("WindowsSandbox") is not None


def launch_windows_sandbox(file_path: Path) -> bool:
    """Generate a .wsb config mapping the file's folder read-only and launch Windows Sandbox."""
    if not windows_sandbox_available():
        return False
    wsb_content = f"""<Configuration>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{file_path.parent.resolve()}</HostFolder>
      <SandboxFolder>C:\\Users\\WDAGUtilityAccount\\Desktop\\QuarantineSample</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
</Configuration>"""
    wsb_path = Path(tempfile.gettempdir()) / f"twin_{file_path.stem}.wsb"
    wsb_path.write_text(wsb_content, encoding="utf-8")
    subprocess.Popen(["WindowsSandbox", str(wsb_path)])
    return True


def _inspect_archive_contents(file_path: Path) -> list[str]:
    """Decompress and inspect Office/ZIP archives for macros, embedded EXEs, and external links."""
    findings: list[str] = []
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            for info in zf.infolist():
                name_lower = info.filename.lower()
                if "vbaproject.bin" in name_lower:
                    findings.append(f"VBA Macro detected ({info.filename})")
                if name_lower.endswith(EMBEDDED_RISK_EXTS):
                    findings.append(f"Embedded executable/script ({info.filename})")
                if info.file_size <= 2 * 1024 * 1024 and (
                    name_lower.endswith(".rels") or name_lower.endswith(".xml") or name_lower.endswith(".txt")
                ):
                    content = zf.read(info.filename)
                    if b'TargetMode="External"' in content and (b"http://" in content or b"https://" in content or b"file://" in content):
                        findings.append(f"External remote template/link in {info.filename}")
                    for ind in SUSPICIOUS_INDICATORS:
                        if ind.lower() in content.lower():
                            findings.append(f"Suspicious command '{ind.decode()}' in {info.filename}")
    except zipfile.BadZipFile:
        findings.append("Corrupted or disguised archive structure")
    except Exception as exc:
        findings.append(f"Archive inspection error: {exc}")
    return findings


def analyze_in_twin(
    file_path: Path,
    sha256: str,
    storage: SandboxStorage,
    auto_launch_wsb: bool = True,
) -> dict[str, Any]:
    """
    Deep Digital Twin inspection:
    - For Office/ZIP files: decompresses and checks for VBA macros, embedded EXEs, external templates, and scripts.
    - For executables/scripts: computes Shannon entropy and scans for injection/persistence indicators.
    - Launches Windows Sandbox automatically if enabled on Windows 11 Pro and file is SUSPICIOUS/UNSAFE.
    """
    try:
        data = file_path.read_bytes()[:2 * 1024 * 1024]
    except Exception as exc:
        return {
            "verdict": "SUSPICIOUS",
            "entropy": 0.0,
            "indicators": [],
            "recommendation": f"Could not read file ({exc}). Do not run.",
            "windows_sandbox_available": windows_sandbox_available(),
            "windows_sandbox_launched": False,
        }

    ext = file_path.suffix.lower()
    entropy = round(_shannon_entropy(data), 2)
    found = [ind.decode("ascii", errors="ignore") for ind in SUSPICIOUS_INDICATORS if ind.lower() in data.lower()]

    if ext in ARCHIVE_EXTENSIONS:
        found.extend(_inspect_archive_contents(file_path))

    is_binary_exec = ext in (".exe", ".dll", ".scr", ".msi", ".sys")

    if len(found) >= 2 or (is_binary_exec and entropy >= 7.2 and len(found) >= 1):
        verdict = "UNSAFE"
        recommendation = "DO NOT INSTALL/OPEN. High-risk indicators detected."
        storage.add_bad_hash(sha256, "DigitalTwin-Sandbox", f"Indicators: {', '.join(found[:3])}")
    elif (is_binary_exec and entropy >= 7.2) or len(found) == 1:
        verdict = "SUSPICIOUS"
        recommendation = "Caution: Suspicious indicator or packed executable detected."
    elif ext in ARCHIVE_EXTENSIONS and not found:
        verdict = "SAFE"
        recommendation = "Deep archive inspection passed: no macros, embedded executables, or external links found."
    elif not is_binary_exec and ext not in (".bat", ".cmd", ".ps1", ".vbs", ".js"):
        verdict = "SAFE"
        recommendation = "Non-executable file passed deep inspection; no malicious indicators found."
    else:
        verdict = "LIKELY_SAFE"
        recommendation = "No obvious malicious indicators found, but file is unsigned. Install only if you trust the source."

    wsb_avail = windows_sandbox_available()
    wsb_launched = False
    if auto_launch_wsb and verdict in ("SUSPICIOUS", "UNSAFE") and wsb_avail:
        wsb_launched = launch_windows_sandbox(file_path)

    return {
        "verdict": verdict,
        "entropy": entropy,
        "indicators": found,
        "recommendation": recommendation,
        "windows_sandbox_available": wsb_avail,
        "windows_sandbox_launched": wsb_launched,
    }
