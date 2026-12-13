"""Fast static triage: streamed SHA-256 hashing, Windows Authenticode check, and parallel folder scan."""

import hashlib
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from sandbox.config import SandboxConfig
from sandbox.storage import SandboxStorage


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


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 in 1MB chunks so large installers are hashed quickly."""
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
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
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip())
            status = str(data.get("Status", "Unknown"))
            subject = str(data.get("Subject", ""))
            publisher = None
            for part in subject.split(","):
                part = part.strip()
                if part.startswith("CN="):
                    publisher = part[3:].strip('"')
                    break
            return status, publisher
    except Exception:
        pass
    return "Unknown", None


def fast_triage(
    file_path: Path,
    storage: SandboxStorage,
    config: SandboxConfig,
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
        sha256 = compute_sha256(file_path)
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
        return TriageResult(
            file_path=str(file_path),
            file_name=file_path.name,
            sha256=cached["sha256"],
            signature_status="Cached",
            verdict=cached["verdict"],
            reason=cached["reason"],
            from_cache=True,
        )

    sha256 = compute_sha256(file_path)

    # 1. Check Bad Monster List
    bad = storage.is_bad_hash(sha256)
    if bad:
        reason = f"Matched known malware hash ({bad['source']}: {bad['reason']})"
        storage.save_scan_cache(str(file_path), stat.st_mtime, stat.st_size, sha256, "UNSAFE", reason)
        return TriageResult(
            file_path=str(file_path),
            file_name=file_path.name,
            sha256=sha256,
            signature_status="NotChecked",
            verdict="UNSAFE",
            reason=reason,
        )

    # 2. Check User Trusted List
    if storage.is_trusted_hash(sha256):
        reason = "User-trusted SHA-256 hash"
        storage.save_scan_cache(str(file_path), stat.st_mtime, stat.st_size, sha256, "SAFE", reason)
        return TriageResult(
            file_path=str(file_path),
            file_name=file_path.name,
            sha256=sha256,
            signature_status="TrustedHash",
            verdict="SAFE",
            reason=reason,
        )

    # 3. Check Digital Signature
    sig_status, publisher = check_signature(file_path)
    if sig_status == "Valid" and publisher:
        if any(tp.lower() in publisher.lower() for tp in config.watcher.trusted_publishers):
            reason = f"Valid digital signature from trusted publisher: {publisher}"
            storage.save_scan_cache(str(file_path), stat.st_mtime, stat.st_size, sha256, "SAFE", reason)
            return TriageResult(
                file_path=str(file_path),
                file_name=file_path.name,
                sha256=sha256,
                signature_status=sig_status,
                publisher=publisher,
                verdict="SAFE",
                reason=reason,
            )

    # Unknown or unsigned -> needs Sandbox / Digital Twin inspection
    reason = f"Unknown file (Signature: {sig_status}, Publisher: {publisher or 'None'}) — needs Sandbox"
    return TriageResult(
        file_path=str(file_path),
        file_name=file_path.name,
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
) -> list[TriageResult]:
    """Scan a folder in parallel, skipping harmless extensions and unchanged files."""
    files = [p for p in folder.rglob("*") if p.is_file()]
    results: list[TriageResult] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(fast_triage, f, storage, config): f for f in files}
        for fut in as_completed(futures):
            try:
                res = fut.result()
                if res.verdict != "SKIPPED":
                    results.append(res)
            except Exception:
                continue
    return results
