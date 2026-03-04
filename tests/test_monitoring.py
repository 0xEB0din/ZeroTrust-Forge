"""Tests for event collection and anomaly detection."""

import time

import pytest

from ztforge.monitoring.collector import EventCollector, EventSeverity, EventType, SecurityEvent
from ztforge.monitoring.anomaly import AnomalyDetector


class TestEventCollector:
    def test_record_and_query(self):
        collector = EventCollector(buffer_size=100)
        event = SecurityEvent(
            event_type=EventType.ACCESS_GRANTED,
            severity=EventSeverity.INFO,
            principal="alice",
            resource="api/data",
        )
        collector.record(event)

        results = collector.query(event_type=EventType.ACCESS_GRANTED)
        assert len(results) == 1
        assert results[0].principal == "alice"

    def test_buffer_overflow(self):
        collector = EventCollector(buffer_size=5)
        for i in range(10):
            collector.record(SecurityEvent(
                event_type=EventType.ACCESS_GRANTED,
                severity=EventSeverity.INFO,
                principal=f"user-{i}",
            ))
        assert collector.stats["total_events"] == 5

    def test_query_by_severity(self):
        collector = EventCollector()
        collector.record(SecurityEvent(
            event_type=EventType.ACCESS_DENIED,
            severity=EventSeverity.HIGH,
            principal="bob",
        ))
        collector.record(SecurityEvent(
            event_type=EventType.ACCESS_GRANTED,
            severity=EventSeverity.INFO,
            principal="alice",
        ))

        high = collector.query(severity=EventSeverity.HIGH)
        assert len(high) == 1
        assert high[0].principal == "bob"

    def test_query_by_principal(self):
        collector = EventCollector()
        collector.record(SecurityEvent(
            event_type=EventType.ACCESS_GRANTED,
            severity=EventSeverity.INFO,
            principal="alice",
        ))
        collector.record(SecurityEvent(
            event_type=EventType.ACCESS_GRANTED,
            severity=EventSeverity.INFO,
            principal="bob",
        ))

        results = collector.query(principal="alice")
        assert all(r.principal == "alice" for r in results)

    def test_event_serialization(self):
        event = SecurityEvent(
            event_type=EventType.POLICY_VIOLATION,
            severity=EventSeverity.CRITICAL,
            principal="attacker",
            resource="vault/keys",
        )
        data = event.to_dict()
        assert data["event_type"] == "policy_violation"
        assert data["severity"] == "critical"

    def test_listener_called(self):
        collector = EventCollector()
        received = []
        collector.add_listener(lambda e: received.append(e))

        collector.record(SecurityEvent(
            event_type=EventType.ACCESS_GRANTED,
            severity=EventSeverity.INFO,
            principal="user",
        ))
        assert len(received) == 1


class TestAnomalyDetector:
    def test_segment_breach_raises_alert(self):
        collector = EventCollector()
        detector = AnomalyDetector(collector, threshold=0.5, cooldown_seconds=0)

        collector.record(SecurityEvent(
            event_type=EventType.SEGMENT_BREACH,
            severity=EventSeverity.CRITICAL,
            principal="intruder",
        ))

        alerts = detector.check_principal("intruder")
        assert len(alerts) >= 1
        assert alerts[0].alert_type == "segment_breach"

    def test_baseline_tracking(self):
        collector = EventCollector()
        detector = AnomalyDetector(collector, threshold=0.9)

        # Generate baseline events
        for _ in range(20):
            collector.record(SecurityEvent(
                event_type=EventType.ACCESS_GRANTED,
                severity=EventSeverity.INFO,
                principal="normal-user",
            ))

        baseline = detector.get_baseline("normal-user")
        assert "access_rate" in baseline
        assert baseline["access_rate"]["count"] == 20
