"""Predictive risk forecasting (EWMA + linear trend) and IsolationForest anomaly detection."""

from datetime import datetime
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

from twin.models import AssetRisk, SystemSnapshot
from twin.storage import TwinStorage


def forecast_risks(
    risks: list[AssetRisk],
    storage: TwinStorage,
    alpha: float = 0.35,
) -> list[AssetRisk]:
    """Update each AssetRisk with EWMA + linear trend forecast and direction arrow."""
    for r in risks:
        history = storage.get_asset_risk_series(r.asset_id, limit=30)
        series = history + [r.expected_impact]
        if len(series) < 2:
            r.trend_direction = "→"
            r.forecast_next_impact = r.expected_impact
            continue

        # EWMA
        ewma = series[0]
        for val in series[1:]:
            ewma = alpha * val + (1.0 - alpha) * ewma

        # Linear trend slope
        x = np.arange(len(series), dtype=float)
        y = np.array(series, dtype=float)
        slope = float(np.polyfit(x, y, 1)[0]) if len(series) >= 3 else (series[-1] - series[-2])

        forecast = max(0.0, round(ewma + slope, 4))
        r.forecast_next_impact = forecast

        delta = forecast - r.expected_impact
        if delta > 0.02 or slope > 0.01:
            r.trend_direction = "↑"
        elif delta < -0.02 or slope < -0.01:
            r.trend_direction = "↓"
        else:
            r.trend_direction = "→"

    return risks


def extract_and_detect_anomalies(
    snapshot: SystemSnapshot,
    storage: TwinStorage,
    min_history: int = 10,
    contamination: float = 0.1,
) -> dict[str, Any]:
    """Record connection features and run IsolationForest if enough history exists."""
    hour = datetime.fromisoformat(snapshot.timestamp).hour
    counts: dict[tuple[int, str], int] = {}
    for c in snapshot.connections:
        key = (c.remote_port, c.process_name or "unknown")
        counts[key] = counts.get(key, 0) + 1

    rows = [
        (snapshot.timestamp, port, pname, cnt, hour)
        for (port, pname), cnt in counts.items()
    ]
    storage.save_connection_features(rows)

    history = storage.get_connection_features(limit=500)
    if len(history) < min_history:
        return {
            "ready": False,
            "anomaly_count": 0,
            "message": f"Not enough history yet ({len(history)}/{min_history} samples)",
        }

    X = np.array(
        [
            [
                float(h["remote_port"]),
                float(abs(hash(h["process_name"])) % 10000),
                float(h["conn_count"]),
                float(h["hour_of_day"]),
            ]
            for h in history
        ],
        dtype=float,
    )

    clf = IsolationForest(contamination=contamination, random_state=42)
    preds = clf.fit_predict(X)
    # Count anomalies in the current snapshot's batch
    current_n = max(1, len(rows))
    recent_preds = preds[-current_n:]
    anomaly_count = int(np.sum(recent_preds == -1))

    return {
        "ready": True,
        "anomaly_count": anomaly_count,
        "message": f"{anomaly_count} anomalous connection pattern(s) detected",
    }
