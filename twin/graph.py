"""Digital Twin directed graph builder using NetworkX."""

from typing import Any

import networkx as nx

from twin.models import SystemSnapshot
from twin.storage import TwinStorage
from twin.vulns import match_software_vulns


def _infer_criticality(
    node_type: str,
    privilege_level: str,
    port: int | None = None,
    process_name: str | None = None,
    overrides: dict[str, Any] | None = None,
) -> tuple[float, str]:
    """Return (criticality 1..10, source 'assets.yaml' | 'inferred')."""
    overrides = overrides or {"processes": {}, "ports": {}}
    if process_name:
        for k, v in (overrides.get("processes") or {}).items():
            if k.lower() == process_name.lower():
                return float(v.get("criticality", 7.0)), "assets.yaml"
    if port is not None:
        ports_ov = overrides.get("ports") or {}
        if port in ports_ov or str(port) in ports_ov:
            entry = ports_ov.get(port) or ports_ov.get(str(port))
            return float(entry.get("criticality", 7.0)), "assets.yaml"

    # Inferred default from privilege level and role
    if node_type == "host":
        return 9.0, "inferred"
    if privilege_level == "SYSTEM/admin":
        return 8.0, "inferred"
    if node_type == "service" and port in (22, 445, 3389, 5432, 3306):
        return 7.5, "inferred"
    if node_type == "service":
        return 6.0, "inferred"
    if node_type == "process":
        return 5.0, "inferred"
    return 3.0, "inferred"


def build_twin_graph(
    snapshot: SystemSnapshot,
    storage: TwinStorage | None = None,
    assets_overrides: dict[str, Any] | None = None,
) -> nx.DiGraph:
    """Build a directed Digital Twin graph from a live SystemSnapshot."""
    g = nx.DiGraph()
    host_id = f"host:{snapshot.hostname}"
    host_crit, host_src = _infer_criticality("host", "SYSTEM/admin", overrides=assets_overrides)

    g.add_node(
        host_id,
        label=snapshot.hostname,
        node_type="host",
        exposure="private-LAN",
        privilege="SYSTEM/admin",
        criticality=host_crit,
        criticality_source=host_src,
        matched_cves=[],
        kev_flag=False,
        epss=0.0,
        cvss=0.0,
        cve_confidence="none",
        os=f"{snapshot.os_name} {snapshot.os_version}",
    )

    proc_by_pid = {p.pid: p for p in snapshot.processes}

    # Add listening services and their owning processes
    for lp in snapshot.listening_ports:
        svc_id = f"service:{lp.port}"
        pname = lp.process_name or "unknown"
        priv = proc_by_pid[lp.pid].privilege_level if lp.pid and lp.pid in proc_by_pid else "unknown"
        crit, crit_src = _infer_criticality(
            "service", priv, port=lp.port, process_name=pname, overrides=assets_overrides
        )
        vuln_info = (
            match_software_vulns(pname, storage)
            if storage is not None
            else {"matched_cves": [], "kev_flag": False, "max_epss": 0.0, "max_cvss": 0.0, "confidence": "none"}
        )

        g.add_node(
            svc_id,
            label=f"Port {lp.port} ({pname})",
            node_type="service",
            port=lp.port,
            exposure=lp.exposure,
            privilege=priv,
            criticality=crit,
            criticality_source=crit_src,
            matched_cves=vuln_info["matched_cves"],
            kev_flag=vuln_info["kev_flag"],
            epss=vuln_info["max_epss"],
            cvss=vuln_info["max_cvss"],
            cve_confidence=vuln_info["confidence"],
        )
        g.add_edge(host_id, svc_id, relation="exposes")

        if lp.pid and lp.pid in proc_by_pid:
            proc = proc_by_pid[lp.pid]
            proc_id = f"process:{proc.name}:{proc.pid}"
            pcrit, psrc = _infer_criticality(
                "process", proc.privilege_level, process_name=proc.name, overrides=assets_overrides
            )
            g.add_node(
                proc_id,
                label=f"{proc.name} (PID {proc.pid})",
                node_type="process",
                exposure=lp.exposure,
                privilege=proc.privilege_level,
                criticality=pcrit,
                criticality_source=psrc,
                matched_cves=vuln_info["matched_cves"],
                kev_flag=vuln_info["kev_flag"],
                epss=vuln_info["max_epss"],
                cvss=vuln_info["max_cvss"],
                cve_confidence=vuln_info["confidence"],
            )
            g.add_edge(svc_id, proc_id, relation="runs_as")
            if proc.privilege_level == "SYSTEM/admin":
                g.add_edge(proc_id, host_id, relation="can_reach")

    # Add distinct remote endpoints from established connections
    for conn in snapshot.connections:
        rem_id = f"remote:{conn.remote_address}"
        if not g.has_node(rem_id):
            g.add_node(
                rem_id,
                label=conn.remote_address,
                node_type="remote",
                exposure="public",
                privilege="unknown",
                criticality=1.0,
                criticality_source="inferred",
                matched_cves=[],
                kev_flag=False,
                epss=0.0,
                cvss=0.0,
                cve_confidence="none",
            )
        if conn.pid and conn.pid in proc_by_pid:
            proc = proc_by_pid[conn.pid]
            proc_id = f"process:{proc.name}:{proc.pid}"
            if not g.has_node(proc_id):
                pcrit, psrc = _infer_criticality(
                    "process", proc.privilege_level, process_name=proc.name, overrides=assets_overrides
                )
                g.add_node(
                    proc_id,
                    label=f"{proc.name} (PID {proc.pid})",
                    node_type="process",
                    exposure="private-LAN",
                    privilege=proc.privilege_level,
                    criticality=pcrit,
                    criticality_source=psrc,
                    matched_cves=[],
                    kev_flag=False,
                    epss=0.0,
                    cvss=0.0,
                    cve_confidence="none",
                )
            g.add_edge(proc_id, rem_id, relation="connects_to")
            g.add_edge(rem_id, proc_id, relation="can_reach")

    # Optional discovered LAN hosts
    for lh in snapshot.lan_hosts:
        lh_id = f"lan:{lh.ip}"
        g.add_node(
            lh_id,
            label=f"LAN {lh.ip}",
            node_type="lan_host",
            exposure="private-LAN",
            privilege="unknown",
            criticality=4.0,
            criticality_source="inferred",
            matched_cves=[],
            kev_flag=False,
            epss=0.0,
            cvss=0.0,
            cve_confidence="none",
        )
        g.add_edge(host_id, lh_id, relation="can_reach")

    return g
