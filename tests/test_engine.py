"""Tests for the policy evaluation engine."""

import time
import tempfile
from pathlib import Path

import pytest
import yaml

from ztforge.core.config import ForgeConfig
from ztforge.core.engine import AccessRequest, Decision, PolicyEngine
from ztforge.core.identity import AuthMethod, DevicePosture, IdentityContext


@pytest.fixture
def policy_dir(tmp_path):
    """Create a temporary policy directory with test policies."""
    policy_data = {
        "policies": [
            {
                "name": "api-read",
                "resource": "api/*",
                "roles": ["engineer"],
                "actions": ["read"],
                "auth_strength": 2,
                "priority": 50,
            },
            {
                "name": "api-write",
                "resource": "api/*",
                "roles": ["admin"],
                "actions": ["read", "write"],
                "auth_strength": 3,
                "priority": 40,
            },
            {
                "name": "public-health",
                "resource": "health/*",
                "roles": [],
                "actions": ["read"],
                "auth_strength": 0,
                "priority": 10,
            },
        ]
    }
    policy_file = tmp_path / "test_policies.yaml"
    policy_file.write_text(yaml.dump(policy_data))
    return tmp_path


@pytest.fixture
def strong_identity():
    """An identity that passes all checks."""
    return IdentityContext(
        principal="alice@corp.com",
        auth_method=AuthMethod.MTLS,
        roles=["engineer"],
        groups=["engineering"],
        device=DevicePosture(
            os_patched=True,
            firewall_enabled=True,
            disk_encrypted=True,
            endpoint_protection=True,
        ),
        source_ip="10.0.2.50",
    )


@pytest.fixture
def weak_identity():
    """An identity with minimal auth."""
    return IdentityContext(
        principal="guest@external.com",
        auth_method=AuthMethod.API_KEY,
        roles=[],
        device=DevicePosture(),
    )


class TestPolicyEngine:
    def test_load_policies(self, policy_dir):
        engine = PolicyEngine()
        count = engine.load_policies(policy_dir)
        assert count == 3
        assert len(engine.policies) == 3

    def test_policies_sorted_by_priority(self, policy_dir):
        engine = PolicyEngine()
        engine.load_policies(policy_dir)
        priorities = [p.priority for p in engine.policies]
        assert priorities == sorted(priorities)

    def test_allow_valid_request(self, policy_dir, strong_identity):
        engine = PolicyEngine()
        engine.load_policies(policy_dir)

        request = AccessRequest(
            identity=strong_identity,
            resource="api/users",
            action="read",
        )
        verdict = engine.evaluate(request)
        assert verdict.is_allowed
        assert verdict.trust_score > 0.0

    def test_deny_wrong_role(self, policy_dir, strong_identity):
        engine = PolicyEngine()
        engine.load_policies(policy_dir)

        strong_identity.roles = ["viewer"]
        request = AccessRequest(
            identity=strong_identity,
            resource="api/users",
            action="read",
        )
        verdict = engine.evaluate(request)
        assert not verdict.is_allowed

    def test_deny_wrong_action(self, policy_dir, strong_identity):
        engine = PolicyEngine()
        engine.load_policies(policy_dir)

        request = AccessRequest(
            identity=strong_identity,
            resource="api/users",
            action="write",
        )
        verdict = engine.evaluate(request)
        # engineer role only has read access
        assert not verdict.is_allowed

    def test_deny_no_matching_resource(self, policy_dir, strong_identity):
        engine = PolicyEngine()
        engine.load_policies(policy_dir)

        request = AccessRequest(
            identity=strong_identity,
            resource="secret/keys",
            action="read",
        )
        verdict = engine.evaluate(request)
        assert not verdict.is_allowed

    def test_deny_weak_identity(self, policy_dir, weak_identity):
        engine = PolicyEngine()
        engine.load_policies(policy_dir)

        request = AccessRequest(
            identity=weak_identity,
            resource="api/data",
            action="read",
        )
        verdict = engine.evaluate(request)
        assert not verdict.is_allowed

    def test_device_posture_affects_score(self, policy_dir):
        engine = PolicyEngine()
        engine.load_policies(policy_dir)

        good_device = IdentityContext(
            principal="user@corp.com",
            auth_method=AuthMethod.MTLS,
            roles=["engineer"],
            device=DevicePosture(
                os_patched=True, firewall_enabled=True,
                disk_encrypted=True, endpoint_protection=True,
            ),
        )
        bad_device = IdentityContext(
            principal="user@corp.com",
            auth_method=AuthMethod.MTLS,
            roles=["engineer"],
            device=DevicePosture(),
        )

        req_good = AccessRequest(identity=good_device, resource="api/data", action="read")
        req_bad = AccessRequest(identity=bad_device, resource="api/data", action="read")

        verdict_good = engine.evaluate(req_good)
        verdict_bad = engine.evaluate(req_bad)

        # Better device posture should yield higher trust score
        assert verdict_good.trust_score > verdict_bad.trust_score

    def test_evaluation_count_increments(self, policy_dir, strong_identity):
        engine = PolicyEngine()
        engine.load_policies(policy_dir)
        assert engine.stats["evaluations"] == 0

        request = AccessRequest(identity=strong_identity, resource="api/x", action="read")
        engine.evaluate(request)
        engine.evaluate(request)
        assert engine.stats["evaluations"] == 2

    def test_resource_pattern_wildcard(self, policy_dir):
        assert PolicyEngine._resource_matches("api/users/123", "api/*")
        assert PolicyEngine._resource_matches("api", "api/*")
        assert not PolicyEngine._resource_matches("admin/panel", "api/*")
        assert PolicyEngine._resource_matches("anything", "*")
