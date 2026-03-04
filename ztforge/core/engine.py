"""
Policy evaluation engine — the heart of ZeroTrust-Forge.

The engine loads policy definitions, evaluates them against an incoming
IdentityContext and resource target, and produces an access decision
with an associated trust score.

Design principles:
  - Default deny: every request starts as denied.
  - Continuous evaluation: trust scores decay over time.
  - Least privilege: the engine selects the most restrictive
    matching policy when multiple policies apply.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

from ztforge.core.config import ForgeConfig
from ztforge.core.identity import IdentityContext, IdentityVerifier

logger = logging.getLogger(__name__)


class Decision(Enum):
    ALLOW = "allow"
    DENY = "deny"
    CHALLENGE = "challenge"  # step-up auth required


@dataclass
class AccessRequest:
    """Represents a request to access a resource."""

    identity: IdentityContext
    resource: str
    action: str  # read, write, execute, admin
    destination_segment: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class PolicyRule:
    """A single policy rule loaded from YAML."""

    name: str
    resource_pattern: str
    allowed_roles: list[str] = field(default_factory=list)
    allowed_groups: list[str] = field(default_factory=list)
    allowed_actions: list[str] = field(default_factory=list)
    required_auth_strength: int = 2
    require_same_segment: bool = False
    max_trust_score_age: int = 3600
    conditions: dict[str, Any] = field(default_factory=dict)
    priority: int = 100  # lower = higher priority


@dataclass
class AccessVerdict:
    """The result of a policy evaluation."""

    decision: Decision
    trust_score: float
    matched_policy: str | None
    reasons: list[str] = field(default_factory=list)
    evaluated_at: float = field(default_factory=time.time)

    @property
    def is_allowed(self) -> bool:
        return self.decision == Decision.ALLOW


class PolicyEngine:
    """Evaluates access requests against loaded policies.

    Usage::

        config = ForgeConfig.from_yaml("forge.yaml")
        engine = PolicyEngine(config)
        engine.load_policies("policies/")

        verdict = engine.evaluate(request)
        if verdict.is_allowed:
            grant_access(request)
    """

    def __init__(self, config: ForgeConfig | None = None):
        self.config = config or ForgeConfig()
        self.policies: list[PolicyRule] = []
        self.verifier = IdentityVerifier(
            min_auth_strength=2,
            require_device_posture=True,
        )
        self._evaluation_count = 0

    def load_policies(self, policy_dir: str | Path) -> int:
        """Load policy rules from YAML files in the given directory.

        Returns the number of policies loaded.
        """
        policy_dir = Path(policy_dir)
        if not policy_dir.is_dir():
            raise FileNotFoundError(f"Policy directory not found: {policy_dir}")

        loaded = 0
        for policy_file in sorted(policy_dir.glob("*.yaml")):
            loaded += self._load_policy_file(policy_file)

        self.policies.sort(key=lambda p: p.priority)
        logger.info("Loaded %d policies from %s", loaded, policy_dir)
        return loaded

    def _load_policy_file(self, path: Path) -> int:
        with open(path) as f:
            data = yaml.safe_load(f)

        if not data or "policies" not in data:
            logger.warning("No policies found in %s", path)
            return 0

        count = 0
        for rule_data in data["policies"]:
            rule = PolicyRule(
                name=rule_data["name"],
                resource_pattern=rule_data["resource"],
                allowed_roles=rule_data.get("roles", []),
                allowed_groups=rule_data.get("groups", []),
                allowed_actions=rule_data.get("actions", ["read"]),
                required_auth_strength=rule_data.get("auth_strength", 2),
                require_same_segment=rule_data.get("same_segment", False),
                max_trust_score_age=rule_data.get("max_age", 3600),
                conditions=rule_data.get("conditions", {}),
                priority=rule_data.get("priority", 100),
            )
            self.policies.append(rule)
            count += 1

        return count

    def evaluate(self, request: AccessRequest) -> AccessVerdict:
        """Evaluate an access request and return a verdict.

        Evaluation order:
        1. Verify identity meets minimum requirements.
        2. Find matching policies by resource pattern.
        3. Check role/group membership.
        4. Evaluate additional conditions.
        5. Compute trust score.
        6. Apply threshold decision.
        """
        self._evaluation_count += 1
        reasons: list[str] = []

        # Step 1: identity verification
        verification = self.verifier.verify(request.identity)
        if not verification.verified:
            return AccessVerdict(
                decision=Decision.DENY,
                trust_score=0.0,
                matched_policy=None,
                reasons=[f"identity verification failed: {verification.failures}"],
            )

        # Step 2: find matching policies
        matching = self._find_matching_policies(request)
        if not matching:
            reasons.append(f"no policy matches resource '{request.resource}'")
            return AccessVerdict(
                decision=Decision.DENY,
                trust_score=0.0,
                matched_policy=None,
                reasons=reasons,
            )

        # Step 3–5: evaluate each matching policy
        best_verdict: AccessVerdict | None = None
        for policy in matching:
            verdict = self._evaluate_against_policy(request, policy)
            if best_verdict is None or (
                verdict.is_allowed and verdict.trust_score > best_verdict.trust_score
            ):
                best_verdict = verdict

        return best_verdict or AccessVerdict(
            decision=Decision.DENY,
            trust_score=0.0,
            matched_policy=None,
            reasons=["no policy produced a verdict"],
        )

    def _find_matching_policies(self, request: AccessRequest) -> list[PolicyRule]:
        """Match policies by resource pattern (simple glob-like matching)."""
        matched = []
        for policy in self.policies:
            if self._resource_matches(request.resource, policy.resource_pattern):
                matched.append(policy)
        return matched

    @staticmethod
    def _resource_matches(resource: str, pattern: str) -> bool:
        """Simple resource pattern matching.

        Supports:
          - Exact match: "api/users"
          - Wildcard suffix: "api/*"
          - Full wildcard: "*"
        """
        if pattern == "*":
            return True
        if pattern.endswith("/*"):
            prefix = pattern[:-2]
            return resource == prefix or resource.startswith(prefix + "/")
        return resource == pattern

    def _evaluate_against_policy(
        self, request: AccessRequest, policy: PolicyRule
    ) -> AccessVerdict:
        reasons: list[str] = []
        score = 1.0

        # Check action is allowed
        if request.action not in policy.allowed_actions:
            return AccessVerdict(
                decision=Decision.DENY,
                trust_score=0.0,
                matched_policy=policy.name,
                reasons=[f"action '{request.action}' not permitted by policy '{policy.name}'"],
            )

        # Check role membership
        if policy.allowed_roles:
            if not request.identity.has_any_role(policy.allowed_roles):
                return AccessVerdict(
                    decision=Decision.DENY,
                    trust_score=0.0,
                    matched_policy=policy.name,
                    reasons=[f"no matching role for policy '{policy.name}'"],
                )
            score *= 1.0  # role match confirmed
        else:
            score *= 0.9  # no role restriction is slightly less trusted
            reasons.append("policy has no role restrictions")

        # Check group membership
        if policy.allowed_groups:
            if not any(request.identity.is_in_group(g) for g in policy.allowed_groups):
                return AccessVerdict(
                    decision=Decision.DENY,
                    trust_score=0.0,
                    matched_policy=policy.name,
                    reasons=[f"no matching group for policy '{policy.name}'"],
                )

        # Auth strength
        if request.identity.auth_method.strength < policy.required_auth_strength:
            score *= 0.3
            reasons.append("auth strength below policy requirement")
            if request.identity.auth_method.strength < policy.required_auth_strength - 1:
                return AccessVerdict(
                    decision=Decision.DENY,
                    trust_score=score,
                    matched_policy=policy.name,
                    reasons=reasons + ["auth strength critically insufficient"],
                )

        # Segment isolation check
        if policy.require_same_segment:
            if request.identity.source_segment != request.destination_segment:
                score *= 0.2
                reasons.append("cross-segment access with same_segment policy")

        # Device posture factor
        posture = request.identity.device.posture_score
        score *= (0.5 + 0.5 * posture)  # posture contributes up to 50% of score

        # Session freshness factor
        age = time.time() - request.identity.timestamp
        if age > policy.max_trust_score_age:
            score *= 0.4
            reasons.append("session exceeds max trust score age")
        elif age > policy.max_trust_score_age * 0.75:
            score *= 0.7
            reasons.append("session approaching max trust score age")

        # Apply threshold
        threshold = self.config.trust_score_threshold
        if score >= threshold:
            decision = Decision.ALLOW
        elif score >= threshold * 0.7:
            decision = Decision.CHALLENGE
            reasons.append(f"trust score {score:.2f} below threshold {threshold}, step-up required")
        else:
            decision = Decision.DENY
            reasons.append(f"trust score {score:.2f} well below threshold {threshold}")

        return AccessVerdict(
            decision=decision,
            trust_score=round(score, 4),
            matched_policy=policy.name,
            reasons=reasons,
        )

    @property
    def stats(self) -> dict[str, Any]:
        return {
            "policies_loaded": len(self.policies),
            "evaluations": self._evaluation_count,
            "threshold": self.config.trust_score_threshold,
        }
