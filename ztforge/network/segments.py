"""
Network topology modeling and segment management.

Builds a graph-based representation of network segments and their
interconnections to support micro-segmentation policy enforcement
and traffic flow analysis.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from ztforge.policies.segmentation import Segment, SegmentationPolicy, SegmentRule, TrafficDirection


@dataclass
class TopologyLink:
    """A directional link between two segments."""

    source: str
    destination: str
    ports: list[int] = field(default_factory=list)
    protocols: list[str] = field(default_factory=lambda: ["tcp"])
    encrypted: bool = True


class NetworkTopology:
    """Graph-based network topology for segment visualization and validation.

    Maintains an adjacency list of segments and the allowed traffic
    flows between them. Used for:
      - Validating segmentation policies for gaps or conflicts
      - Generating network diagrams
      - Detecting transitive trust paths
    """

    def __init__(self, policy: SegmentationPolicy):
        self.policy = policy
        self._adjacency: dict[str, list[TopologyLink]] = defaultdict(list)
        self._build_topology()

    def _build_topology(self) -> None:
        """Build adjacency list from segmentation policy rules."""
        for rule in self.policy.rules:
            if rule.deny:
                continue
            link = TopologyLink(
                source=rule.source_segment,
                destination=rule.destination_segment,
                ports=rule.allowed_ports,
                protocols=rule.allowed_protocols,
            )
            self._adjacency[rule.source_segment].append(link)
            if rule.direction == TrafficDirection.BOTH:
                reverse = TopologyLink(
                    source=rule.destination_segment,
                    destination=rule.source_segment,
                    ports=rule.allowed_ports,
                    protocols=rule.allowed_protocols,
                )
                self._adjacency[rule.destination_segment].append(reverse)

    def find_path(self, source: str, destination: str) -> list[str] | None:
        """BFS to find if a communication path exists between segments."""
        if source == destination:
            return [source]

        visited: set[str] = set()
        queue: list[tuple[str, list[str]]] = [(source, [source])]

        while queue:
            current, path = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)

            for link in self._adjacency.get(current, []):
                next_seg = link.destination
                if next_seg == destination:
                    return path + [next_seg]
                if next_seg not in visited:
                    queue.append((next_seg, path + [next_seg]))

        return None

    def find_transitive_risks(self) -> list[dict[str, Any]]:
        """Detect transitive trust paths that could enable lateral movement.

        If A -> B and B -> C are allowed, an attacker who compromises
        a host in B could potentially reach C even if A -> C is denied.
        """
        risks = []
        segments = list(self.policy.segments.keys())

        for src in segments:
            for dst in segments:
                if src == dst:
                    continue
                # Check if direct traffic is denied
                direct = self.policy.check_traffic(src, dst, 443)
                if direct.allowed:
                    continue
                # Check if an indirect path exists
                path = self.find_path(src, dst)
                if path and len(path) > 2:
                    risks.append({
                        "source": src,
                        "destination": dst,
                        "transitive_path": path,
                        "risk": "lateral_movement",
                        "description": (
                            f"Direct traffic {src}->{dst} is denied, but transitive "
                            f"path exists: {' -> '.join(path)}"
                        ),
                    })

        return risks

    def get_segment_connections(self, segment_name: str) -> dict[str, Any]:
        """Return all connections for a given segment."""
        outbound = self._adjacency.get(segment_name, [])
        inbound = [
            link for links in self._adjacency.values()
            for link in links if link.destination == segment_name
        ]
        return {
            "segment": segment_name,
            "outbound": [{"to": l.destination, "ports": l.ports} for l in outbound],
            "inbound": [{"from": l.source, "ports": l.ports} for l in inbound],
        }

    def export_topology(self) -> dict[str, Any]:
        """Export the full topology as a serializable dict."""
        return {
            "segments": {
                name: seg.to_dict() for name, seg in self.policy.segments.items()
            },
            "links": [
                {
                    "source": link.source,
                    "destination": link.destination,
                    "ports": link.ports,
                    "protocols": link.protocols,
                    "encrypted": link.encrypted,
                }
                for links in self._adjacency.values()
                for link in links
            ],
            "transitive_risks": self.find_transitive_risks(),
        }
