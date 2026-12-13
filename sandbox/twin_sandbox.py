"""Digital Twin / Sandbox analyzer for unknown or unsigned files."""

import math
import shutil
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


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def windows_sandbox_available() -> bool:
    return shutil.which("WindowsSandbox") is not None


def analyze_in_twin(
    file_path: Path,
    sha256: str,
    storage: SandboxStorage,
) -> dict[str, Any]:
    """
    Deep Digital Twin inspection for unknown/unsigned files:
    - Computes Shannon entropy (detects packed/encrypted payloads)
    - Scans for suspicious system/injection/persistence indicators
    - Self-learns: if high-risk indicators are found, saves SHA-256 to bad_hashes
    """
    try:
        data = file_path.read_bytes()[:2 * 1024 * 1024]  # Inspect up to first 2MB
    except Exception as exc:
        return {
            "verdict": "SUSPICIOUS",
            "entropy": 0.0,
            "indicators": [],
            "recommendation": f"Could not read file ({exc}). Do not run.",
            "windows_sandbox_available": windows_sandbox_available(),
        }

    entropy = round(_shannon_entropy(data), 2)
    found = [ind.decode("ascii", errors="ignore") for ind in SUSPICIOUS_INDICATORS if ind.lower() in data.lower()]
    ext = file_path.suffix.lower()
    is_binary_exec = ext in (".exe", ".dll", ".scr", ".msi", ".sys")

    if len(found) >= 2 or (is_binary_exec and entropy >= 7.2 and len(found) >= 1):
        verdict = "UNSAFE"
        recommendation = "DO NOT INSTALL. High-risk behavior indicators detected."
        storage.add_bad_hash(sha256, "DigitalTwin-Sandbox", f"Indicators: {', '.join(found[:3])}")
    elif (is_binary_exec and entropy >= 7.2) or len(found) == 1:
        verdict = "SUSPICIOUS"
        recommendation = "Caution: Unsigned file with packed code or system-level APIs. Test in Windows Sandbox first."
    elif not is_binary_exec and ext not in (".bat", ".cmd", ".ps1", ".vbs", ".js"):
        verdict = "SAFE"
        recommendation = "Standard non-executable file (compression is normal); no malicious indicators found."
    else:
        verdict = "LIKELY_SAFE"
        recommendation = "No obvious malicious indicators found, but file is unsigned. Install only if you trust the source."

    return {
        "verdict": verdict,
        "entropy": entropy,
        "indicators": found,
        "recommendation": recommendation,
        "windows_sandbox_available": windows_sandbox_available(),
    }
