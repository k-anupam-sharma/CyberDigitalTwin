"""Synthetic Threat Modeling via Monte Carlo attack-path simulation."""

from collections import Counter
from typing import Any

import networkx as nx
import numpy as np

from twin.models import AssetRisk, AttackPath

EXPOSURE_WEIGHT = {
    "all-interfaces": 0.45,
    "public": 0.40,
    "private-LAN": 0.25,
    "loopback-only": 0.08,
}

PRIVILEGE_WEIGHT = {
    "SYSTEM/admin": 0.25,
    "user": 0.12,
    "unknown": 0.10,
}

FALLBACK_MITRE = {
    "exposes": "T1190 - Exploit Public-Facing Application",
    "runs_as": "T1068 - Exploitation for Privilege Escalation",
    "can_reach": "T1021 - Remote Services",
    "connects_to": "T1071 - Application Layer Protocol",
}


def compute_edge_probability(node_attrs: dict[str, Any]) -> tuple[float, dict[str, Any]]:
    """
    Compute deterministic per-edge compromise probability in [0.02, 0.95].
    Formula:
      p = clamp(exposure_w + priv_w + epss_w + cvss_w + kev_bonus, 0.02, 0.95)
    """
    exposure = node_attrs.get("exposure", "loopback-only")
    privilege = node_attrs.get("privilege", "unknown")
    epss = float(node_attrs.get("epss", 0.0))
    cvss = float(node_attrs.get("cvss", 0.0))
    kev_flag = bool(node_attrs.get("kev_flag", False))

    exp_w = EXPOSURE_WEIGHT.get(exposure, 0.10)
    priv_w = PRIVILEGE_WEIGHT.get(privilege, 0.10)
    epss_w = 0.25 * epss
    cvss_w = 0.015 * cvss
    kev_bonus = 0.20 if kev_flag else 0.0

    raw = exp_w + priv_w + epss_w + cvss_w + kev_bonus
    prob = float(min(0.95, max(0.02, raw)))

    breakdown = {
        "formula": "clamp(exposure_w + priv_w + 0.25*epss + 0.015*cvss + kev_bonus, 0.02, 0.95)",
        "exposure": exposure,
        "exposure_w": exp_w,
        "privilege": privilege,
        "priv_w": priv_w,
        "epss": epss,
        "epss_w": round(epss_w, 4),
        "cvss": cvss,
        "cvss_w": round(cvss_w, 4),
        "kev_flag": kev_flag,
        "kev_bonus": kev_bonus,
        "edge_probability": round(prob, 4),
    }
    return prob, breakdown


def _map_step_to_mitre(relation: str, mitre_cache: list[dict[str, str]] | None) -> str:
    if mitre_cache:
        tactic_map = {
            "exposes": "initial-access",
            "runs_as": "privilege-escalation",
            "can_reach": "lateral-movement",
            "connects_to": "command-and-control",
        }
        target_tactic = tactic_map.get(relation, "execution")
        for t in mitre_cache:
            if t.get("tactic") == target_tactic:
                return f"{t['technique_id']} - {t['name']}"
    return FALLBACK_MITRE.get(relation, "T1059 - Command and Scripting Interpreter")


def run_monte_carlo(
    graph: nx.DiGraph,
    trials: int = 5000,
    max_path_length: int = 5,
    mitre_cache: list[dict[str, str]] | None = None,
    seed: int = 42,
) -> list[AssetRisk]:
    """Run Monte Carlo attack-path simulation on the Digital Twin graph."""
    if graph.number_of_nodes() == 0:
        return []

    rng = np.random.default_rng(seed)
    entry_points = [
        n
        for n, d in graph.nodes(data=True)
        if d.get("node_type") in ("remote", "service")
        and d.get("exposure") in ("all-interfaces", "public", "private-LAN", "loopback-only")
    ]
    if not entry_points:
        entry_points = list(graph.nodes())[:1]

    edge_probs: dict[tuple[str, str], float] = {}
    for u, v in graph.edges():
        p, _ = compute_edge_probability(graph.nodes[v])
        edge_probs[(u, v)] = p

    compromise_counts: Counter[str] = Counter()
    path_counts: dict[str, Counter[tuple[str, ...]]] = {n: Counter() for n in graph.nodes()}

    for _ in range(trials):
        start = entry_points[int(rng.integers(0, len(entry_points)))]
        start_prob, _ = compute_edge_probability(graph.nodes[start])
        if rng.random() > start_prob:
            continue

        visited = [start]
        curr = start
        compromise_counts[start] += 1
        path_counts[start][tuple(visited)] += 1

        for _step in range(max_path_length):
            neighbors = [nbr for nbr in graph.successors(curr) if nbr not in visited]
            if not neighbors:
                break
            nxt = neighbors[int(rng.integers(0, len(neighbors)))]
            if rng.random() <= edge_probs.get((curr, nxt), 0.1):
                visited.append(nxt)
                compromise_counts[nxt] += 1
                path_counts[nxt][tuple(visited)] += 1
                curr = nxt
            else:
                break

    risks: list[AssetRisk] = []
    for node_id, attrs in graph.nodes(data=True):
        if attrs.get("node_type") == "remote":
            continue
        prob = compromise_counts[node_id] / float(trials)
        crit = float(attrs.get("criticality", 5.0))
        impact = round(prob * crit, 4)
        _, breakdown = compute_edge_probability(attrs)
        breakdown["compromise_probability"] = round(prob, 4)
        breakdown["criticality"] = crit
        breakdown["criticality_source"] = attrs.get("criticality_source", "inferred")
        breakdown["expected_impact_formula"] = "compromise_probability * criticality"
        breakdown["expected_impact"] = impact

        top_paths: list[AttackPath] = []
        for p_tuple, cnt in path_counts[node_id].most_common(3):
            mitre_steps: list[str] = []
            for i in range(len(p_tuple) - 1):
                rel = graph.edges[p_tuple[i], p_tuple[i + 1]].get("relation", "can_reach")
                mitre_steps.append(_map_step_to_mitre(rel, mitre_cache))
            top_paths.append(
                AttackPath(
                    nodes=list(p_tuple),
                    probability=round(cnt / float(trials), 4),
                    mitre_techniques=mitre_steps,
                )
            )

        risks.append(
            AssetRisk(
                asset_id=node_id,
                label=attrs.get("label", node_id),
                node_type=attrs.get("node_type", "unknown"),
                compromise_probability=round(prob, 4),
                criticality=crit,
                criticality_source=attrs.get("criticality_source", "inferred"),
                expected_impact=impact,
                top_paths=top_paths,
                formula_breakdown=breakdown,
            )
        )

    risks.sort(key=lambda r: r.expected_impact, reverse=True)
    return risks


def apply_whatif(
    graph: nx.DiGraph,
    close_port: int | None = None,
    stop_process: str | None = None,
    trials: int = 5000,
    mitre_cache: list[dict[str, str]] | None = None,
) -> tuple[list[AssetRisk], list[AssetRisk]]:
    """Clone the twin graph, apply simulated defensive changes, and return (before, after) risks."""
    before = run_monte_carlo(graph, trials=trials, mitre_cache=mitre_cache)
    cloned = graph.copy()

    if close_port is not None:
        svc_node = f"service:{close_port}"
        if cloned.has_node(svc_node):
            cloned.remove_node(svc_node)

    if stop_process:
        target = stop_process.lower()
        to_remove = [
            n
            for n, d in cloned.nodes(data=True)
            if d.get("node_type") == "process" and target in d.get("label", "").lower()
        ]
        for n in to_remove:
            cloned.remove_node(n)

    after = run_monte_carlo(cloned, trials=trials, mitre_cache=mitre_cache)
    return before, after
