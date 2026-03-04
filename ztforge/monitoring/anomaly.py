"""
Statistical anomaly detection for Zero Trust monitoring.

Tracks behavioral baselines and flags deviations that may indicate
compromise, lateral movement, or policy misconfiguration.
"""

from __future__ import annotations

import math
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from ztforge.monitoring.collector import (
    EventCollector,
    EventSeverity,
    EventType,
    SecurityEvent,
)


@dataclass
class AnomalyAlert:
    """An alert raised when anomalous behavior is detected."""

    alert_type: str
    principal: str
    description: str
    severity: EventSeverity
    score: float  # 0.0–1.0, how anomalous
    baseline_value: float
    observed_value: float
    metadata: dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


class AnomalyDetector:
    """Detects anomalies in access patterns using statistical baselines.

    Tracks per-principal metrics and flags behavior that deviates
    significantly from the established baseline. Uses an exponentially
    weighted moving average (EWMA) to adapt to gradual changes while
    still catching sudden spikes.

    This is a lightweight detector suitable for edge deployment.
    For production, consider integrating with dedicated ML pipelines.
    """

    def __init__(
        self,
        collector: EventCollector,
        threshold: float = 0.85,
        baseline_alpha: float = 0.1,
        cooldown_seconds: int = 300,
    ):
        self.collector = collector
        self.threshold = threshold
        self.alpha = baseline_alpha
        self.cooldown_seconds = cooldown_seconds

        # Per-principal baselines: metric_name -> {mean, variance, count}
        self._baselines: dict[str, dict[str, _BaselineStats]] = defaultdict(dict)
        self._last_alert_time: dict[str, float] = {}
        self.alerts: list[AnomalyAlert] = []

        # Register as event listener
        collector.add_listener(self._on_event)

    def _on_event(self, event: SecurityEvent) -> None:
        """Process incoming events for anomaly signals."""
        principal = event.principal
        now = event.timestamp

        # Track access frequency
        self._update_baseline(principal, "access_rate", 1.0, now)

        # Track denial rate
        if event.event_type == EventType.ACCESS_DENIED:
            self._update_baseline(principal, "denial_rate", 1.0, now)
            # Sudden spike in denials is suspicious
            stats = self._baselines[principal].get("denial_rate")
            if stats and stats.count > 10:
                z_score = stats.z_score(1.0)
                if z_score > 2.0:
                    self._raise_alert(
                        alert_type="high_denial_rate",
                        principal=principal,
                        description=f"Unusual denial spike for {principal} (z={z_score:.2f})",
                        severity=EventSeverity.HIGH,
                        score=min(1.0, z_score / 4.0),
                        baseline=stats.mean,
                        observed=1.0,
                    )

        # Track cross-segment access
        if event.event_type == EventType.SEGMENT_BREACH:
            self._raise_alert(
                alert_type="segment_breach",
                principal=principal,
                description=f"Cross-segment access attempt by {principal}",
                severity=EventSeverity.CRITICAL,
                score=0.95,
                baseline=0.0,
                observed=1.0,
            )

    def _update_baseline(self, principal: str, metric: str, value: float, ts: float) -> None:
        if metric not in self._baselines[principal]:
            self._baselines[principal][metric] = _BaselineStats()
        self._baselines[principal][metric].update(value, self.alpha)

    def _raise_alert(
        self,
        alert_type: str,
        principal: str,
        description: str,
        severity: EventSeverity,
        score: float,
        baseline: float,
        observed: float,
    ) -> None:
        # Cooldown check
        key = f"{principal}:{alert_type}"
        now = time.time()
        last = self._last_alert_time.get(key, 0)
        if now - last < self.cooldown_seconds:
            return

        if score < self.threshold:
            return

        alert = AnomalyAlert(
            alert_type=alert_type,
            principal=principal,
            description=description,
            severity=severity,
            score=score,
            baseline_value=baseline,
            observed_value=observed,
        )
        self.alerts.append(alert)
        self._last_alert_time[key] = now

        # Record as event
        self.collector.record(SecurityEvent(
            event_type=EventType.ANOMALY_DETECTED,
            severity=severity,
            principal=principal,
            details={"alert_type": alert_type, "score": score},
        ))

    def get_baseline(self, principal: str) -> dict[str, Any]:
        """Return current baseline statistics for a principal."""
        if principal not in self._baselines:
            return {}
        return {
            metric: {"mean": s.mean, "variance": s.variance, "count": s.count}
            for metric, s in self._baselines[principal].items()
        }

    def check_principal(self, principal: str) -> list[AnomalyAlert]:
        """Return all unresolved alerts for a principal."""
        return [a for a in self.alerts if a.principal == principal]


class _BaselineStats:
    """Exponentially weighted moving average statistics."""

    def __init__(self) -> None:
        self.mean: float = 0.0
        self.variance: float = 0.0
        self.count: int = 0

    def update(self, value: float, alpha: float) -> None:
        self.count += 1
        if self.count == 1:
            self.mean = value
            self.variance = 0.0
            return
        diff = value - self.mean
        self.mean += alpha * diff
        self.variance = (1 - alpha) * (self.variance + alpha * diff * diff)

    def z_score(self, value: float) -> float:
        """Compute z-score of a value against the baseline."""
        if self.variance <= 0 or self.count < 2:
            return 0.0
        std = math.sqrt(self.variance)
        if std == 0:
            return 0.0
        return abs(value - self.mean) / std
