"""
Mutual TLS policy configuration and certificate management.

Handles generation of CA certificates, service certificates, and
the policy rules that govern which services can communicate via mTLS.
"""

from __future__ import annotations

import datetime
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

logger = logging.getLogger(__name__)


@dataclass
class MTLSPolicy:
    """Defines mTLS communication rules between services."""

    name: str
    source_service: str
    destination_service: str
    allowed: bool = True
    require_client_cert: bool = True
    min_key_size: int = 256  # EC key size in bits
    allowed_sans: list[str] = field(default_factory=list)
    max_cert_lifetime_days: int = 90

    def validate_connection(
        self, client_cn: str, client_sans: list[str], key_bits: int
    ) -> MTLSValidationResult:
        """Validate an mTLS connection against this policy."""
        issues: list[str] = []

        if not self.allowed:
            issues.append(
                f"mTLS communication from {self.source_service} "
                f"to {self.destination_service} is not permitted"
            )

        if key_bits < self.min_key_size:
            issues.append(f"key size {key_bits} below minimum {self.min_key_size}")

        if self.allowed_sans:
            unexpected = set(client_sans) - set(self.allowed_sans)
            if unexpected:
                issues.append(f"unexpected SANs: {unexpected}")

        return MTLSValidationResult(
            valid=len(issues) == 0,
            policy_name=self.name,
            client_cn=client_cn,
            issues=issues,
        )


@dataclass
class MTLSValidationResult:
    """Result of mTLS connection validation."""

    valid: bool
    policy_name: str
    client_cn: str
    issues: list[str] = field(default_factory=list)


class CertificateAuthority:
    """Lightweight CA for generating mTLS certificates.

    This is intended for development, testing, and internal PKI
    bootstrapping — not as a replacement for production CAs like
    Vault PKI, AWS ACM, or step-ca.
    """

    def __init__(self, cn: str = "ZTForge Internal CA", validity_days: int = 365):
        self.cn = cn
        self.validity_days = validity_days
        self._ca_key: ec.EllipticCurvePrivateKey | None = None
        self._ca_cert: x509.Certificate | None = None

    def initialize(self) -> None:
        """Generate the CA key pair and self-signed certificate."""
        self._ca_key = ec.generate_private_key(ec.SECP384R1())

        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, self.cn),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ZeroTrust-Forge"),
        ])

        self._ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(self._ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
            .not_valid_after(
                datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(days=self.validity_days)
            )
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=True,
                    crl_sign=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(self._ca_key, hashes.SHA384())
        )
        logger.info("CA initialized: CN=%s", self.cn)

    def issue_service_cert(
        self,
        service_name: str,
        sans: list[str] | None = None,
        validity_days: int = 90,
    ) -> tuple[bytes, bytes]:
        """Issue a service certificate signed by this CA.

        Returns:
            Tuple of (certificate_pem, private_key_pem).
        """
        if not self._ca_key or not self._ca_cert:
            raise RuntimeError("CA not initialized. Call initialize() first.")

        service_key = ec.generate_private_key(ec.SECP256R1())

        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, service_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ZeroTrust-Forge"),
        ])

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self._ca_cert.subject)
            .public_key(service_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
            .not_valid_after(
                datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(days=validity_days)
            )
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=True,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        )

        # Add SANs
        san_list: list[x509.GeneralName] = [x509.DNSName(service_name)]
        if sans:
            for san in sans:
                san_list.append(x509.DNSName(san))
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False,
        )

        cert = builder.sign(self._ca_key, hashes.SHA384())

        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        key_pem = service_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

        logger.info("Issued certificate for service: %s", service_name)
        return cert_pem, key_pem

    def save_ca_cert(self, path: str | Path) -> None:
        """Export the CA certificate to a PEM file."""
        if not self._ca_cert:
            raise RuntimeError("CA not initialized.")
        path = Path(path)
        path.write_bytes(self._ca_cert.public_bytes(serialization.Encoding.PEM))

    @property
    def ca_cert_pem(self) -> bytes:
        if not self._ca_cert:
            raise RuntimeError("CA not initialized.")
        return self._ca_cert.public_bytes(serialization.Encoding.PEM)

    def get_ca_info(self) -> dict[str, Any]:
        if not self._ca_cert:
            return {"status": "not initialized"}
        return {
            "cn": self.cn,
            "serial": self._ca_cert.serial_number,
            "not_before": self._ca_cert.not_valid_before_utc.isoformat(),
            "not_after": self._ca_cert.not_valid_after_utc.isoformat(),
        }
