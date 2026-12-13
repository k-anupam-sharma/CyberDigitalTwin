"""Sync public malware SHA-256 hash feeds (MalwareBazaar) into local SQLite."""

from datetime import datetime, timezone

import httpx

from sandbox.storage import SandboxStorage

MALWAREBAZAAR_RECENT_SHA256 = "https://bazaar.abuse.ch/export/txt/sha256/recent/"


def sync_bad_hashes(storage: SandboxStorage) -> str:
    """Download recent known-bad SHA-256 hashes from MalwareBazaar for offline checking."""
    now = datetime.now(timezone.utc).isoformat()
    try:
        with httpx.Client(timeout=20.0, follow_redirects=True) as client:
            resp = client.get(MALWAREBAZAAR_RECENT_SHA256)
            resp.raise_for_status()
        rows = []
        for line in resp.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if len(line) == 64:
                rows.append((line.lower(), "MalwareBazaar", "Known malware sample", now))
        storage.upsert_bad_hashes(rows)
        return f"OK ({len(rows)} malware hashes cached)"
    except Exception as exc:
        return f"FAILED ({exc})"
