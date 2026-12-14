"""Fast static triage: streamed SHA-256 hashing, Windows Authenticode check, and parallel folder scan."""

import hashlib
import json
import re
import subprocess
import sys
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from sandbox.config import SandboxConfig
from sandbox.storage import SandboxStorage

ProgressCallback = Callable[[str, str, str], None]


class TriageResult(BaseModel):
    file_path: str
    file_name: str
    size_bytes: int = 0
    sha256: str
    signature_status: str
    publisher: str | None = None
    verdict: Literal["SAFE", "UNSAFE", "NEEDS_SANDBOX", "SKIPPED"]
    reason: str
    from_cache: bool = False


def compute_sha256(
    file_path: Path,
    progress_cb: Callable[[int, int], None] | None = None,
) -> str:
    """Compute SHA-256 in 1MB chunks so large installers are hashed quickly."""
    total = file_path.stat().st_size if progress_cb else 0
    done = 0
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
            if progress_cb and total > 0:
                done += len(chunk)
                progress_cb(done, total)
    return h.hexdigest().lower()


def check_signature(file_path: Path) -> tuple[str, str | None]:
    """Check Windows Authenticode digital signature via PowerShell."""
    if sys.platform != "win32":
        return "NotSupported", None

    ps_cmd = (
        f"$sig = Get-AuthenticodeSignature -LiteralPath '{str(file_path).replace(chr(39), chr(39)*2)}'; "
        "$pub = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }; "
        "@{ Status = $sig.Status.ToString(); Subject = $pub } | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip())
            status = str(data.get("Status", "Unknown"))
            subject = str(data.get("Subject", ""))
            publisher = None
            m = re.search(r'CN=(?:"([^"]+)"|([^,]+))', subject)
            if m:
                publisher = (m.group(1) or m.group(2) or "").strip()
            return status, publisher
    except Exception:
        pass
    return "Unknown", None


def _emit(cb: ProgressCallback | None, stage: str, text: str, state: str = "active") -> None:
    if cb:
        cb(stage, text, state)


def fast_triage(
    file_path: Path,
    storage: SandboxStorage,
    config: SandboxConfig,
    progress_cb: ProgressCallback | None = None,
) -> TriageResult:
    """
    2-5 second Fast Check:
    1. Skip non-risky extensions (photos, docs, etc.)
    2. Check scan_cache (0 seconds if unchanged)
    3. Compute SHA-256 and check Bad Monster List & Trusted List
    4. Check Windows Digital Signature
    """
    stat = file_path.stat()
    ext = file_path.suffix.lower()
    if ext not in [e.lower() for e in config.watcher.risky_extensions]:
        _emit(progress_cb, "sig", "Skipped (Non-exe)", "idle")
        _emit(progress_cb, "sha", "Hashing SHA-256...", "active")
        sha256 = compute_sha256(file_path)
        _emit(progress_cb, "sha", f"Hashed ({sha256[:10]}...)", "ok")
        return TriageResult(
            file_path=str(file_path),
            file_name=file_path.name,
            size_bytes=stat.st_size,
            sha256=sha256,
            signature_status="NotExecutable",
            verdict="SKIPPED",
            reason=f"Non-executable file ({ext or 'none'}), Size: {stat.st_size:,} bytes, SHA-256: {sha256[:16]}...",
        )

    cached = storage.get_cached_scan(str(file_path), stat.st_mtime, stat.st_size)
    if cached:
        c_verdict = cached["verdict"]
        _emit(progress_cb, "sha", "Cached Hash", "ok" if c_verdict == "SAFE" else "fail")
        _emit(progress_cb, "sig", "Cached Verdict", "ok" if c_verdict == "SAFE" else "warn")
        return TriageResult(
            file_path=str(file_path),
            file_name=file_path.name,
            size_bytes=stat.st_size,
            sha256=cached["sha256"],
            signature_status="Cached",
            verdict=c_verdict,
            reason=cached["reason"],
            from_cache=True,
        )

    _emit(progress_cb, "sha", "Hashing SHA-256...", "active")
    last_pct = -1

    def _on_hash_chunk(done: int, total: int) -> None:
        nonlocal last_pct
        if total >= 10 * 1024 * 1024:
            pct = int((done * 100) / total)
            if pct >= last_pct + 10 or pct == 100:
                last_pct = pct
                _emit(progress_cb, "sha", f"Hashing ({pct}%)...", "active")

    sha256 = compute_sha256(file_path, progress_cb=_on_hash_chunk if progress_cb else None)

    # 1. Check Bad Monster List
    _emit(progress_cb, "sha", "Checking Bad List...", "active")
    bad = storage.is_bad_hash(sha256)
    if bad:
        reason = f"Matched known malware hash ({bad['source']}: {bad['reason']})"
        storage.save_scan_cache(str(file_path), stat.st_mtime, stat.st_size, sha256, "UNSAFE", reason)
        _emit(progress_cb, "sha", "FAILED (Known Malware)", "fail")
        _emit(progress_cb, "sig", "Blocked", "fail")
        return TriageResult(
            file_path=str(file_path),
            file_name=file_path.name,
            size_bytes=stat.st_size,
            sha256=sha256,
            signature_status="NotChecked",
            verdict="UNSAFE",
            reason=reason,
        )

    # 2. Check User Trusted List
    if storage.is_trusted_hash(sha256):
        reason = "User-trusted SHA-256 hash"
        storage.save_scan_cache(str(file_path), stat.st_mtime, stat.st_size, sha256, "SAFE", reason)
        _emit(progress_cb, "sha", "PASSED (Trusted Hash)", "ok")
        _emit(progress_cb, "sig", "Trusted", "ok")
        return TriageResult(
            file_path=str(file_path),
            file_name=file_path.name,
            size_bytes=stat.st_size,
            sha256=sha256,
            signature_status="TrustedHash",
            verdict="SAFE",
            reason=reason,
        )

    _emit(progress_cb, "sha", "Clean (Not in Bad List)", "ok")

    # 3. Check Digital Signature
    _emit(progress_cb, "sig", "Checking Signature...", "active")
    sig_status, publisher = check_signature(file_path)
    if sig_status == "Valid" and publisher:
        is_explicit_trusted = any(
            tp.lower() in publisher.lower() for tp in config.watcher.trusted_publishers
        )
        if is_explicit_trusted or config.watcher.trust_valid_signatures:
            reason = (
                f"Valid digital signature from trusted publisher: {publisher}"
                if is_explicit_trusted
                else f"Valid Windows-verified digital signature (Publisher: {publisher})"
            )
            storage.save_scan_cache(str(file_path), stat.st_mtime, stat.st_size, sha256, "SAFE", reason)
            _emit(progress_cb, "sig", f"Valid ({publisher[:22]})", "ok")
            return TriageResult(
                file_path=str(file_path),
                file_name=file_path.name,
                size_bytes=stat.st_size,
                sha256=sha256,
                signature_status=sig_status,
                publisher=publisher,
                verdict="SAFE",
                reason=reason,
            )

    _emit(progress_cb, "sig", f"{sig_status} ({publisher or 'Unsigned'})", "warn")

    # Unknown or unsigned -> needs Sandbox / Digital Twin inspection
    reason = f"Unknown file (Signature: {sig_status}, Publisher: {publisher or 'None'}) — needs Sandbox"
    return TriageResult(
        file_path=str(file_path),
        file_name=file_path.name,
        size_bytes=stat.st_size,
        sha256=sha256,
        signature_status=sig_status,
        publisher=publisher,
        verdict="NEEDS_SANDBOX",
        reason=reason,
    )


def scan_folder(
    folder: Path,
    storage: SandboxStorage,
    config: SandboxConfig,
    max_workers: int = 4,
    progress_cb: Callable[[int, int, str, str], None] | None = None,
) -> list[TriageResult]:
    """Scan a folder in parallel, skipping harmless extensions and unchanged files."""
    files = [p for p in folder.rglob("*") if p.is_file()]
    total = len(files)
    if progress_cb:
        progress_cb(0, total, folder.name, "SCANNING")

    results: list[TriageResult] = []
    done_count = 0
    lock = threading.Lock()

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(fast_triage, f, storage, config): f for f in files}
        for fut in as_completed(futures):
            f_path = futures[fut]
            verdict_label = "ERROR"
            try:
                res = fut.result()
                verdict_label = res.verdict
                if res.verdict != "SKIPPED":
                    results.append(res)
            except Exception:
                pass
            if progress_cb:
                with lock:
                    done_count += 1
                    progress_cb(done_count, total, f_path.name, verdict_label)
    return results
