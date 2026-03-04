"""
Micro-segmentation policy definitions.

Defines network segments and the rules governing traffic flow
between them. Follows a default-deny model where cross-segment
traffic must be explicitly allowed.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class TrafficDirection(Enum):
    INGRESS = "ingress"
    EGRESS = "egress"
    BOTH = "both"


@dataclass
class Segment:
    """A network micro-segment with its properties and boundaries."""

    name: str
    cidr: str
    vlan_id: int | None = None
    environment: str = "production"
    classification: str = "internal"
    tags: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        # Validate CIDR notation
        self._network = ipaddress.ip_network(self.cidr, strict=False)

    @property
    def network(self) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
        return self._network

    @property
    def host_count(self) -> int:
        return self._network.num_addresses - 2  # subtract network + broadcast

    def contains_ip(self, ip: str) -> bool:
        return ipaddress.ip_address(ip) in self._network

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "cidr": self.cidr,
            "vlan_id": self.vlan_id,
            "environment": self.environment,
            "classification": self.classification,
            "host_count": self.host_count,
            "tags": self.tags,
        }


@dataclass
class SegmentRule:
    """A rule governing traffic between two segments."""

    name: str
    source_segment: str
    destination_segment: str
    direction: TrafficDirection = TrafficDirection.INGRESS
    allowed_ports: list[int] = field(default_factory=list)
    allowed_protocols: list[str] = field(default_factory=lambda: ["tcp"])
    deny: bool = False
    log: bool = True
    priority: int = 100


class SegmentationPolicy:
    """Manages segments and the rules between them.

    Implements a default-deny segmentation model: traffic between
    segments is blocked unless an explicit allow rule exists.
    """

    def __init__(self, default_deny: bool = True):
        self.default_deny = default_deny
        self.segments: dict[str, Segment] = {}
        self.rules: list[SegmentRule] = []

    def add_segment(self, segment: Segment) -> None:
        if segment.name in self.segments:
            raise ValueError(f"Segment '{segment.name}' already exists")
        self._check_overlap(segment)
        self.segments[segment.name] = segment

    def _check_overlap(self, new_segment: Segment) -> None:
        """Ensure no CIDR overlap with existing segments."""
        for existing in self.segments.values():
            if new_segment.network.overlaps(existing.network):
                raise ValueError(
                    f"Segment '{new_segment.name}' ({new_segment.cidr}) "
                    f"overlaps with '{existing.name}' ({existing.cidr})"
                )

    def add_rule(self, rule: SegmentRule) -> None:
        # Validate referenced segments exist
        for seg_name in [rule.source_segment, rule.destination_segment]:
            if seg_name != "*" and seg_name not in self.segments:
                raise ValueError(f"Segment '{seg_name}' not found")
        self.rules.append(rule)
        self.rules.sort(key=lambda r: r.priority)

    def check_traffic(
        self, source_segment: str, dest_segment: str, port: int, protocol: str = "tcp"
    ) -> TrafficVerdict:
        """Check if traffic between segments is allowed."""
        # Same-segment traffic is always allowed
        if source_segment == dest_segment:
            return TrafficVerdict(
                allowed=True,
                matched_rule="implicit-same-segment",
                source=source_segment,
                destination=dest_segment,
            )

        # Find matching rules (highest priority first — lowest number)
        for rule in self.rules:
            if not self._rule_matches(rule, source_segment, dest_segment, port, protocol):
                continue

            return TrafficVerdict(
                allowed=not rule.deny,
                matched_rule=rule.name,
                source=source_segment,
                destination=dest_segment,
                log=rule.log,
            )

        # Default deny
        return TrafficVerdict(
            allowed=not self.default_deny,
            matched_rule="default-deny" if self.default_deny else "default-allow",
            source=source_segment,
            destination=dest_segment,
        )

    @staticmethod
    def _rule_matches(
        rule: SegmentRule, source: str, dest: str, port: int, protocol: str
    ) -> bool:
        # Match source
        if rule.source_segment != "*" and rule.source_segment != source:
            return False
        # Match destination
        if rule.destination_segment != "*" and rule.destination_segment != dest:
            return False
        # Match port
        if rule.allowed_ports and port not in rule.allowed_ports:
            return False
        # Match protocol
        if protocol not in rule.allowed_protocols:
            return False
        return True

    def get_topology(self) -> dict[str, Any]:
        """Return a summary of the segmentation topology."""
        return {
            "segments": {name: seg.to_dict() for name, seg in self.segments.items()},
            "rules": len(self.rules),
            "default_deny": self.default_deny,
        }


@dataclass
class TrafficVerdict:
    """Result of a traffic flow check."""

    allowed: bool
    matched_rule: str
    source: str
    destination: str
    log: bool = True

    def __str__(self) -> str:
        action = "ALLOW" if self.allowed else "DENY"
        return f"[{action}] {self.source} -> {self.destination} (rule: {self.matched_rule})"
