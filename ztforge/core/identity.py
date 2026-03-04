"""
Identity context and verification for Zero Trust access decisions.

Every request in a Zero Trust model must carry an identity context that
gets evaluated against policies. This module defines the identity
representation and the verification pipeline.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class AuthMethod(Enum):
    """Supported authentication methods, ordered by strength."""

    NONE = "none"
    API_KEY = "api_key"
    BEARER_TOKEN = "bearer_token"
    MTLS = "mtls"
    MTLS_AND_TOKEN = "mtls_and_token"

    @property
    def strength(self) -> int:
        _scores = {
            "none": 0,
            "api_key": 1,
            "bearer_token": 2,
            "mtls": 3,
            "mtls_and_token": 4,
        }
        return _scores[self.value]


@dataclass
class DevicePosture:
    """Device posture attributes collected at connection time."""

    os_type: str = "unknown"
    os_patched: bool = False
    firewall_enabled: bool = False
    disk_encrypted: bool = False
    endpoint_protection: bool = False

    @property
    def posture_score(self) -> float:
        """Score from 0.0 to 1.0 based on device security posture."""
        checks = [
            self.os_patched,
            self.firewall_enabled,
            self.disk_encrypted,
            self.endpoint_protection,
        ]
        return sum(checks) / len(checks) if checks else 0.0


@dataclass
class IdentityContext:
    """Encapsulates everything known about a requesting identity.

    This is the core input to the policy engine. It captures who is
    making the request, how they authenticated, from where, and the
    security posture of their device.
    """

    principal: str
    auth_method: AuthMethod = AuthMethod.NONE
    roles: list[str] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    source_ip: str = ""
    source_segment: str = ""
    device: DevicePosture = field(default_factory=DevicePosture)
    metadata: dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    @property
    def fingerprint(self) -> str:
        """Deterministic hash of the identity for audit logging."""
        raw = f"{self.principal}:{self.auth_method.value}:{self.source_ip}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def has_role(self, role: str) -> bool:
        return role in self.roles

    def has_any_role(self, roles: list[str]) -> bool:
        return bool(set(self.roles) & set(roles))

    def is_in_group(self, group: str) -> bool:
        return group in self.groups


class IdentityVerifier:
    """Runs verification checks against an IdentityContext.

    The verifier doesn't authenticate — it assumes authentication
    happened upstream. Instead, it validates that the identity context
    meets minimum requirements for a given access level.
    """

    def __init__(self, min_auth_strength: int = 2, require_device_posture: bool = True):
        self.min_auth_strength = min_auth_strength
        self.require_device_posture = require_device_posture

    def verify(self, identity: IdentityContext) -> VerificationResult:
        failures: list[str] = []

        if not identity.principal:
            failures.append("missing principal")

        if identity.auth_method.strength < self.min_auth_strength:
            failures.append(
                f"auth method '{identity.auth_method.value}' below minimum strength "
                f"(got {identity.auth_method.strength}, need {self.min_auth_strength})"
            )

        if self.require_device_posture and identity.device.posture_score < 0.5:
            failures.append(
                f"device posture score {identity.device.posture_score:.2f} below 0.50 threshold"
            )

        session_age = time.time() - identity.timestamp
        if session_age > 3600:
            failures.append(f"session age {session_age:.0f}s exceeds 3600s maximum")

        return VerificationResult(
            verified=len(failures) == 0,
            identity=identity,
            failures=failures,
        )


@dataclass
class VerificationResult:
    """Outcome of identity verification."""

    verified: bool
    identity: IdentityContext
    failures: list[str] = field(default_factory=list)

    @property
    def summary(self) -> str:
        if self.verified:
            return f"VERIFIED principal={self.identity.principal}"
        return f"DENIED principal={self.identity.principal} reasons={self.failures}"
