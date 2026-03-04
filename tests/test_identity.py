"""Tests for identity context and verification."""

import time

import pytest

from ztforge.core.identity import (
    AuthMethod,
    DevicePosture,
    IdentityContext,
    IdentityVerifier,
)


class TestAuthMethod:
    def test_strength_ordering(self):
        assert AuthMethod.NONE.strength < AuthMethod.API_KEY.strength
        assert AuthMethod.API_KEY.strength < AuthMethod.BEARER_TOKEN.strength
        assert AuthMethod.BEARER_TOKEN.strength < AuthMethod.MTLS.strength
        assert AuthMethod.MTLS.strength < AuthMethod.MTLS_AND_TOKEN.strength


class TestDevicePosture:
    def test_full_posture_score(self):
        device = DevicePosture(
            os_patched=True, firewall_enabled=True,
            disk_encrypted=True, endpoint_protection=True,
        )
        assert device.posture_score == 1.0

    def test_no_posture_score(self):
        device = DevicePosture()
        assert device.posture_score == 0.0

    def test_partial_posture_score(self):
        device = DevicePosture(os_patched=True, firewall_enabled=True)
        assert device.posture_score == 0.5


class TestIdentityContext:
    def test_fingerprint_deterministic(self):
        ctx = IdentityContext(
            principal="alice", auth_method=AuthMethod.MTLS, source_ip="10.0.0.1"
        )
        fp1 = ctx.fingerprint
        fp2 = ctx.fingerprint
        assert fp1 == fp2
        assert len(fp1) == 16

    def test_has_role(self):
        ctx = IdentityContext(principal="bob", roles=["admin", "engineer"])
        assert ctx.has_role("admin")
        assert not ctx.has_role("viewer")

    def test_has_any_role(self):
        ctx = IdentityContext(principal="bob", roles=["engineer"])
        assert ctx.has_any_role(["admin", "engineer"])
        assert not ctx.has_any_role(["admin", "viewer"])

    def test_is_in_group(self):
        ctx = IdentityContext(principal="bob", groups=["engineering", "platform"])
        assert ctx.is_in_group("engineering")
        assert not ctx.is_in_group("security")


class TestIdentityVerifier:
    def test_verify_strong_identity(self):
        identity = IdentityContext(
            principal="alice@corp.com",
            auth_method=AuthMethod.MTLS,
            device=DevicePosture(
                os_patched=True, firewall_enabled=True,
                disk_encrypted=True, endpoint_protection=True,
            ),
        )
        verifier = IdentityVerifier(min_auth_strength=2)
        result = verifier.verify(identity)
        assert result.verified
        assert not result.failures

    def test_deny_missing_principal(self):
        identity = IdentityContext(principal="", auth_method=AuthMethod.MTLS)
        verifier = IdentityVerifier()
        result = verifier.verify(identity)
        assert not result.verified
        assert "missing principal" in result.failures

    def test_deny_weak_auth(self):
        identity = IdentityContext(
            principal="user",
            auth_method=AuthMethod.API_KEY,
            device=DevicePosture(
                os_patched=True, firewall_enabled=True,
                disk_encrypted=True, endpoint_protection=True,
            ),
        )
        verifier = IdentityVerifier(min_auth_strength=3)
        result = verifier.verify(identity)
        assert not result.verified
        assert any("auth method" in f for f in result.failures)

    def test_deny_poor_device_posture(self):
        identity = IdentityContext(
            principal="user",
            auth_method=AuthMethod.MTLS,
            device=DevicePosture(),  # all false
        )
        verifier = IdentityVerifier(require_device_posture=True)
        result = verifier.verify(identity)
        assert not result.verified
        assert any("posture" in f for f in result.failures)

    def test_skip_device_posture_check(self):
        identity = IdentityContext(
            principal="user",
            auth_method=AuthMethod.MTLS,
            device=DevicePosture(),
        )
        verifier = IdentityVerifier(require_device_posture=False)
        result = verifier.verify(identity)
        assert result.verified

    def test_deny_expired_session(self):
        identity = IdentityContext(
            principal="user",
            auth_method=AuthMethod.MTLS,
            device=DevicePosture(
                os_patched=True, firewall_enabled=True,
                disk_encrypted=True, endpoint_protection=True,
            ),
            timestamp=time.time() - 7200,  # 2 hours ago
        )
        verifier = IdentityVerifier()
        result = verifier.verify(identity)
        assert not result.verified
        assert any("session age" in f for f in result.failures)
