"""Tests for micro-segmentation policies."""

import pytest

from ztforge.policies.segmentation import (
    Segment,
    SegmentationPolicy,
    SegmentRule,
    TrafficDirection,
)
from ztforge.network.segments import NetworkTopology


@pytest.fixture
def three_tier_policy():
    """A typical 3-tier segmentation layout."""
    policy = SegmentationPolicy(default_deny=True)

    policy.add_segment(Segment(name="dmz", cidr="10.0.1.0/24", vlan_id=100))
    policy.add_segment(Segment(name="app", cidr="10.0.2.0/24", vlan_id=200))
    policy.add_segment(Segment(name="data", cidr="10.0.3.0/24", vlan_id=300))

    # DMZ -> App on 443
    policy.add_rule(SegmentRule(
        name="dmz-to-app", source_segment="dmz", destination_segment="app",
        allowed_ports=[443], priority=10,
    ))
    # App -> Data on 5432
    policy.add_rule(SegmentRule(
        name="app-to-data", source_segment="app", destination_segment="data",
        allowed_ports=[5432], priority=10,
    ))

    return policy


class TestSegment:
    def test_valid_cidr(self):
        seg = Segment(name="test", cidr="192.168.1.0/24")
        assert seg.host_count == 254

    def test_contains_ip(self):
        seg = Segment(name="test", cidr="10.0.1.0/24")
        assert seg.contains_ip("10.0.1.50")
        assert not seg.contains_ip("10.0.2.50")

    def test_invalid_cidr_raises(self):
        with pytest.raises(ValueError):
            Segment(name="bad", cidr="not-a-cidr")


class TestSegmentationPolicy:
    def test_default_deny(self, three_tier_policy):
        verdict = three_tier_policy.check_traffic("dmz", "data", 443)
        assert not verdict.allowed
        assert verdict.matched_rule == "default-deny"

    def test_allow_matching_rule(self, three_tier_policy):
        verdict = three_tier_policy.check_traffic("dmz", "app", 443)
        assert verdict.allowed
        assert verdict.matched_rule == "dmz-to-app"

    def test_deny_wrong_port(self, three_tier_policy):
        verdict = three_tier_policy.check_traffic("dmz", "app", 22)
        assert not verdict.allowed

    def test_same_segment_always_allowed(self, three_tier_policy):
        verdict = three_tier_policy.check_traffic("app", "app", 9999)
        assert verdict.allowed
        assert verdict.matched_rule == "implicit-same-segment"

    def test_overlapping_cidr_rejected(self):
        policy = SegmentationPolicy()
        policy.add_segment(Segment(name="a", cidr="10.0.1.0/24"))
        with pytest.raises(ValueError, match="overlaps"):
            policy.add_segment(Segment(name="b", cidr="10.0.1.0/25"))

    def test_duplicate_segment_rejected(self):
        policy = SegmentationPolicy()
        policy.add_segment(Segment(name="a", cidr="10.0.1.0/24"))
        with pytest.raises(ValueError, match="already exists"):
            policy.add_segment(Segment(name="a", cidr="10.0.2.0/24"))


class TestNetworkTopology:
    def test_path_exists(self, three_tier_policy):
        topo = NetworkTopology(three_tier_policy)
        path = topo.find_path("dmz", "data")
        assert path == ["dmz", "app", "data"]

    def test_no_direct_path(self, three_tier_policy):
        topo = NetworkTopology(three_tier_policy)
        path = topo.find_path("data", "dmz")
        assert path is None

    def test_same_segment_path(self, three_tier_policy):
        topo = NetworkTopology(three_tier_policy)
        path = topo.find_path("app", "app")
        assert path == ["app"]

    def test_transitive_risk_detected(self, three_tier_policy):
        topo = NetworkTopology(three_tier_policy)
        risks = topo.find_transitive_risks()
        # dmz -> data is denied directly but reachable via app
        dmz_data_risks = [r for r in risks if r["source"] == "dmz" and r["destination"] == "data"]
        assert len(dmz_data_risks) == 1
        assert dmz_data_risks[0]["transitive_path"] == ["dmz", "app", "data"]

    def test_export_topology(self, three_tier_policy):
        topo = NetworkTopology(three_tier_policy)
        export = topo.export_topology()
        assert "segments" in export
        assert "links" in export
        assert len(export["segments"]) == 3
