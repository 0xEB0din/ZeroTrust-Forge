"""
Security event collection and aggregation.

Collects access events, policy evaluation results, and network
flow data for continuous monitoring and anomaly detection.
"""

from __future__ import annotations

import json
import logging
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Iterator

logger = logging.getLogger(__name__)


class EventSeverity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventType(Enum):
    ACCESS_GRANTED = "access_granted"
    ACCESS_DENIED = "access_denied"
    AUTH_FAILURE = "auth_failure"
    POLICY_VIOLATION = "policy_violation"
    SEGMENT_BREACH = "segment_breach"
    CERT_ISSUED = "cert_issued"
    CERT_EXPIRED = "cert_expired"
    ANOMALY_DETECTED = "anomaly_detected"
    CONFIG_CHANGE = "config_change"


@dataclass
class SecurityEvent:
    """A single security event in the monitoring pipeline."""

    event_type: EventType
    severity: EventSeverity
    principal: str
    source_ip: str = ""
    resource: str = ""
    action: str = ""
    segment: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["event_type"] = self.event_type.value
        data["severity"] = self.severity.value
        return data

    def to_json(self) -> str:
        return json.dumps(self.to_dict())


class EventCollector:
    """Collects and buffers security events for analysis.

    Events are stored in a bounded ring buffer. When the buffer is
    full, the oldest events are dropped. For production use, events
    should be forwarded to a SIEM or log aggregation system.
    """

    def __init__(self, buffer_size: int = 10000):
        self._buffer: deque[SecurityEvent] = deque(maxlen=buffer_size)
        self._counters: dict[str, int] = {}
        self._listeners: list[Any] = []

    def record(self, event: SecurityEvent) -> None:
        """Record a security event."""
        self._buffer.append(event)

        # Update counters
        key = event.event_type.value
        self._counters[key] = self._counters.get(key, 0) + 1

        # Notify listeners
        for listener in self._listeners:
            try:
                listener(event)
            except Exception:
                logger.exception("Event listener error")

    def add_listener(self, callback: Any) -> None:
        """Register a callback for real-time event processing."""
        self._listeners.append(callback)

    def query(
        self,
        event_type: EventType | None = None,
        severity: EventSeverity | None = None,
        principal: str | None = None,
        since: float | None = None,
        limit: int = 100,
    ) -> list[SecurityEvent]:
        """Query events with optional filters."""
        results: list[SecurityEvent] = []
        for event in reversed(self._buffer):
            if event_type and event.event_type != event_type:
                continue
            if severity and event.severity != severity:
                continue
            if principal and event.principal != principal:
                continue
            if since and event.timestamp < since:
                continue
            results.append(event)
            if len(results) >= limit:
                break
        return results

    def events_since(self, timestamp: float) -> Iterator[SecurityEvent]:
        """Yield events that occurred after the given timestamp."""
        for event in self._buffer:
            if event.timestamp >= timestamp:
                yield event

    @property
    def stats(self) -> dict[str, Any]:
        return {
            "total_events": len(self._buffer),
            "buffer_capacity": self._buffer.maxlen,
            "counters": dict(self._counters),
        }
