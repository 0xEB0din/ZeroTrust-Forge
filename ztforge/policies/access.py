"""
Access control policy definitions and evaluation.

Implements tiered access control where each tier defines escalating
requirements for identity verification, device posture, and
network context.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from ztforge.core.identity import IdentityContext


class AccessTier(IntEnum):
    """Access tiers with increasing privilege requirements.

    Each tier builds on the requirements of the previous tier.
    """

    PUBLIC = 0       # No authentication required
    INTERNAL = 1     # Valid identity, any auth method
    CONFIDENTIAL = 2 # Strong auth + device posture
    RESTRICTED = 3   # mTLS + role-based + segment isolation
    CRITICAL = 4     # mTLS + MFA + admin role + full posture


# Minimum requirements per tier
TIER_REQUIREMENTS: dict[AccessTier, dict[str, Any]] = {
    AccessTier.PUBLIC: {
        "min_auth_strength": 0,
        "min_posture_score": 0.0,
        "require_segment_match": False,
    },
    AccessTier.INTERNAL: {
        "min_auth_strength": 1,
        "min_posture_score": 0.0,
        "require_segment_match": False,
    },
    AccessTier.CONFIDENTIAL: {
        "min_auth_strength": 2,
        "min_posture_score": 0.5,
        "require_segment_match": False,
    },
    AccessTier.RESTRICTED: {
        "min_auth_strength": 3,
        "min_posture_score": 0.75,
        "require_segment_match": True,
    },
    AccessTier.CRITICAL: {
        "min_auth_strength": 4,
        "min_posture_score": 1.0,
        "require_segment_match": True,
    },
}


@dataclass
class AccessPolicy:
    """Defines access requirements for a resource or resource group."""

    name: str
    tier: AccessTier
    resources: list[str] = field(default_factory=list)
    allowed_roles: list[str] = field(default_factory=list)
    allowed_groups: list[str] = field(default_factory=list)
    allowed_actions: list[str] = field(default_factory=lambda: ["read"])
    allowed_source_segments: list[str] = field(default_factory=list)
    time_restrictions: dict[str, Any] = field(default_factory=dict)

    def check(self, identity: IdentityContext, action: str, segment: str = "") -> PolicyCheckResult:
        """Evaluate whether an identity meets this policy's requirements."""
        violations: list[str] = []
        requirements = TIER_REQUIREMENTS[self.tier]

        # Auth strength
        if identity.auth_method.strength < requirements["min_auth_strength"]:
            violations.append(
                f"auth strength {identity.auth_method.strength} "
                f"< required {requirements['min_auth_strength']} for tier {self.tier.name}"
            )

        # Device posture
        if identity.device.posture_score < requirements["min_posture_score"]:
            violations.append(
                f"device posture {identity.device.posture_score:.2f} "
                f"< required {requirements['min_posture_score']:.2f}"
            )

        # Role check
        if self.allowed_roles and not identity.has_any_role(self.allowed_roles):
            violations.append(f"identity lacks required roles: {self.allowed_roles}")

        # Group check
        if self.allowed_groups:
            if not any(identity.is_in_group(g) for g in self.allowed_groups):
                violations.append(f"identity not in required groups: {self.allowed_groups}")

        # Action check
        if action not in self.allowed_actions:
            violations.append(f"action '{action}' not in allowed actions: {self.allowed_actions}")

        # Segment check
        if requirements["require_segment_match"] and self.allowed_source_segments:
            if segment not in self.allowed_source_segments:
                violations.append(
                    f"segment '{segment}' not in allowed segments: {self.allowed_source_segments}"
                )

        return PolicyCheckResult(
            allowed=len(violations) == 0,
            policy_name=self.name,
            tier=self.tier,
            violations=violations,
        )


@dataclass
class PolicyCheckResult:
    """Result of evaluating an identity against an access policy."""

    allowed: bool
    policy_name: str
    tier: AccessTier
    violations: list[str] = field(default_factory=list)

    def __str__(self) -> str:
        status = "PASS" if self.allowed else "FAIL"
        detail = "" if self.allowed else f" violations={self.violations}"
        return f"[{status}] policy={self.policy_name} tier={self.tier.name}{detail}"
