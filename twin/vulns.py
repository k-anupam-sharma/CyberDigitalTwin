"""Vulnerability dataset synchronization (sync) and offline CVE/KEV/EPSS matching."""

import csv
import gzip
import io
import json
import logging
from datetime import datetime, timezone
from typing import Any

import httpx

from twin.storage import TwinStorage

logger = logging.getLogger(__name__)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_CSV_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MITRE_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)


def sync_all(storage: TwinStorage, nvd_results_per_page: int = 200) -> dict[str, str]:
    """Download and cache public threat datasets into ./data/twin.db."""
    now = datetime.now(timezone.utc).isoformat()
    results: dict[str, str] = {}

    with httpx.Client(timeout=30.0, follow_redirects=True) as client:
        # 1. CISA KEV
        try:
            resp = client.get(CISA_KEV_URL)
            resp.raise_for_status()
            vulns = resp.json().get("vulnerabilities", [])
            rows = [
                (
                    v.get("cveID", ""),
                    v.get("vendorProject", ""),
                    v.get("product", ""),
                    v.get("vulnerabilityName", ""),
                    v.get("dateAdded", ""),
                )
                for v in vulns
                if v.get("cveID")
            ]
            storage.upsert_kev(rows)
            storage.update_sync_meta("cisa_kev", now, len(rows))
            results["cisa_kev"] = f"OK ({len(rows)} CVEs)"
        except Exception as exc:
            results["cisa_kev"] = f"FAILED ({exc})"

        # 2. EPSS Daily CSV (gzipped)
        try:
            resp = client.get(EPSS_CSV_URL)
            resp.raise_for_status()
            with gzip.GzipFile(fileobj=io.BytesIO(resp.content)) as gz:
                text = gz.read().decode("utf-8", errors="replace")
            lines = [ln for ln in text.splitlines() if not ln.startswith("#")]
            reader = csv.DictReader(lines)
            rows = []
            for r in reader:
                cve = r.get("cve")
                if cve:
                    rows.append((cve, float(r.get("epss", 0.0)), float(r.get("percentile", 0.0))))
            storage.upsert_epss(rows)
            storage.update_sync_meta("epss", now, len(rows))
            results["epss"] = f"OK ({len(rows)} scores)"
        except Exception as exc:
            results["epss"] = f"FAILED ({exc})"

        # 3. NVD CVE API 2.0 (fetch recent page to respect rate limits)
        try:
            resp = client.get(NVD_API_URL, params={"resultsPerPage": nvd_results_per_page, "startIndex": 0})
            resp.raise_for_status()
            vulns = resp.json().get("vulnerabilities", [])
            rows = []
            for item in vulns:
                cve = item.get("cve", {})
                cve_id = cve.get("id")
                if not cve_id:
                    continue
                descs = cve.get("descriptions", [])
                desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
                cvss = 5.0
                metrics = cve.get("metrics", {})
                for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    if key in metrics and metrics[key]:
                        cvss = float(metrics[key][0].get("cvssData", {}).get("baseScore", 5.0))
                        break
                products: list[str] = []
                for cfg in cve.get("configurations", []):
                    for node in cfg.get("nodes", []):
                        for match in node.get("cpeMatch", []):
                            crit = match.get("criteria", "")
                            parts = crit.split(":")
                            if len(parts) >= 5:
                                products.append(f"{parts[3]}:{parts[4]}")
                rows.append((cve_id, desc[:500], cvss, json.dumps(list(set(products)))))
            storage.upsert_nvd(rows)
            storage.update_sync_meta("nvd", now, len(rows))
            results["nvd"] = f"OK ({len(rows)} CVEs)"
        except Exception as exc:
            results["nvd"] = f"FAILED ({exc})"

        # 4. MITRE ATT&CK Enterprise STIX
        try:
            resp = client.get(MITRE_STIX_URL)
            resp.raise_for_status()
            objects = resp.json().get("objects", [])
            rows = []
            for obj in objects:
                if obj.get("type") == "attack-pattern" and not obj.get("revoked"):
                    ext_refs = obj.get("external_references", [])
                    tech_id = next(
                        (r.get("external_id") for r in ext_refs if r.get("source_name") == "mitre-attack"),
                        None,
                    )
                    phases = obj.get("kill_chain_phases", [])
                    tactic = phases[0].get("phase_name", "execution") if phases else "execution"
                    if tech_id and obj.get("name"):
                        rows.append((tech_id, obj["name"], tactic))
            storage.upsert_mitre(rows)
            storage.update_sync_meta("mitre_attack", now, len(rows))
            results["mitre_attack"] = f"OK ({len(rows)} techniques)"
        except Exception as exc:
            results["mitre_attack"] = f"FAILED ({exc})"

    return results


def match_software_vulns(
    software_name: str | None,
    storage: TwinStorage,
) -> dict[str, Any]:
    """Best-effort offline match of a process/service name against cached NVD/KEV/EPSS."""
    if not software_name:
        return {"matched_cves": [], "kev_flag": False, "max_epss": 0.0, "max_cvss": 0.0, "confidence": "none"}

    clean = software_name.lower().replace(".exe", "").strip()
    if len(clean) < 3:
        return {"matched_cves": [], "kev_flag": False, "max_epss": 0.0, "max_cvss": 0.0, "confidence": "none"}

    matches = storage.lookup_vulns_for_product(clean, limit=5)
    if not matches:
        return {"matched_cves": [], "kev_flag": False, "max_epss": 0.0, "max_cvss": 0.0, "confidence": "none"}

    return {
        "matched_cves": [m["cve_id"] for m in matches],
        "kev_flag": any(bool(m["is_kev"]) for m in matches),
        "max_epss": max(float(m["epss"]) for m in matches),
        "max_cvss": max(float(m["cvss_score"] or 0.0) for m in matches),
        "confidence": "approximate (keyword match)",
    }
