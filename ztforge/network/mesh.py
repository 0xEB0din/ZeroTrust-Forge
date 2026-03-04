"""
Service mesh configuration for Zero Trust service-to-service communication.

Models service endpoints and their mTLS-secured communication
channels, supporting the principle that no service should be
implicitly trusted based on network location alone.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from ztforge.policies.mtls import CertificateAuthority, MTLSPolicy

logger = logging.getLogger(__name__)


@dataclass
class ServiceEndpoint:
    """A service registered in the mesh."""

    name: str
    host: str
    port: int
    segment: str
    protocol: str = "https"
    health_check_path: str = "/healthz"
    tags: list[str] = field(default_factory=list)
    mtls_enabled: bool = True

    @property
    def address(self) -> str:
        return f"{self.protocol}://{self.host}:{self.port}"


class ServiceMesh:
    """Manages service-to-service communication policies.

    Tracks registered services, their mTLS policies, and provides
    certificate issuance through the integrated CA.
    """

    def __init__(self, ca: CertificateAuthority | None = None):
        self.services: dict[str, ServiceEndpoint] = {}
        self.policies: list[MTLSPolicy] = []
        self.ca = ca

    def register_service(self, endpoint: ServiceEndpoint) -> None:
        """Register a service in the mesh."""
        if endpoint.name in self.services:
            raise ValueError(f"Service '{endpoint.name}' already registered")
        self.services[endpoint.name] = endpoint
        logger.info("Registered service: %s at %s", endpoint.name, endpoint.address)

    def add_communication_policy(self, policy: MTLSPolicy) -> None:
        """Define an mTLS policy between two services."""
        self.policies.append(policy)

    def can_communicate(self, source: str, destination: str) -> bool:
        """Check if two services are allowed to communicate."""
        for policy in self.policies:
            if policy.source_service == source and policy.destination_service == destination:
                return policy.allowed
        # Default deny — no policy means no communication
        return False

    def issue_certificates(self, service_name: str) -> tuple[bytes, bytes] | None:
        """Issue mTLS certificates for a registered service."""
        if not self.ca:
            raise RuntimeError("No CA configured for certificate issuance")

        endpoint = self.services.get(service_name)
        if not endpoint:
            raise ValueError(f"Service '{service_name}' not found")

        sans = [endpoint.host, f"{service_name}.local"]
        return self.ca.issue_service_cert(service_name, sans=sans)

    def get_communication_matrix(self) -> dict[str, dict[str, bool]]:
        """Generate a service-to-service communication matrix."""
        service_names = sorted(self.services.keys())
        matrix: dict[str, dict[str, bool]] = {}
        for src in service_names:
            matrix[src] = {}
            for dst in service_names:
                if src == dst:
                    matrix[src][dst] = True
                else:
                    matrix[src][dst] = self.can_communicate(src, dst)
        return matrix

    def get_mesh_summary(self) -> dict[str, Any]:
        return {
            "services": len(self.services),
            "policies": len(self.policies),
            "ca_initialized": self.ca is not None,
            "endpoints": {
                name: {"address": ep.address, "segment": ep.segment, "mtls": ep.mtls_enabled}
                for name, ep in self.services.items()
            },
        }
