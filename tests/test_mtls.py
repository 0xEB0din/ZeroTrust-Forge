"""Tests for mTLS certificate management."""

from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key

import pytest

from ztforge.policies.mtls import CertificateAuthority, MTLSPolicy


class TestCertificateAuthority:
    def test_initialize_ca(self):
        ca = CertificateAuthority(cn="Test CA")
        ca.initialize()
        info = ca.get_ca_info()
        assert info["cn"] == "Test CA"
        assert "serial" in info

    def test_ca_cert_pem(self):
        ca = CertificateAuthority()
        ca.initialize()
        pem = ca.ca_cert_pem
        assert pem.startswith(b"-----BEGIN CERTIFICATE-----")

    def test_issue_service_cert(self):
        ca = CertificateAuthority()
        ca.initialize()

        cert_pem, key_pem = ca.issue_service_cert("my-service", sans=["my-service.local"])

        assert cert_pem.startswith(b"-----BEGIN CERTIFICATE-----")
        assert key_pem.startswith(b"-----BEGIN PRIVATE KEY-----")

        # Verify the cert can be parsed
        cert = x509.load_pem_x509_certificate(cert_pem)
        assert "my-service" in cert.subject.rfc4514_string()

        # Verify the key can be loaded
        key = load_pem_private_key(key_pem, password=None)
        assert key is not None

    def test_issue_cert_without_init_raises(self):
        ca = CertificateAuthority()
        with pytest.raises(RuntimeError, match="not initialized"):
            ca.issue_service_cert("svc")

    def test_save_ca_cert(self, tmp_path):
        ca = CertificateAuthority()
        ca.initialize()
        out = tmp_path / "ca.pem"
        ca.save_ca_cert(out)
        assert out.exists()
        content = out.read_bytes()
        assert b"BEGIN CERTIFICATE" in content


class TestMTLSPolicy:
    def test_valid_connection(self):
        policy = MTLSPolicy(
            name="test",
            source_service="svc-a",
            destination_service="svc-b",
            allowed_sans=["svc-a", "svc-a.local"],
        )
        result = policy.validate_connection("svc-a", ["svc-a", "svc-a.local"], 256)
        assert result.valid

    def test_deny_not_allowed(self):
        policy = MTLSPolicy(
            name="deny-test",
            source_service="svc-a",
            destination_service="svc-b",
            allowed=False,
        )
        result = policy.validate_connection("svc-a", [], 256)
        assert not result.valid

    def test_deny_weak_key(self):
        policy = MTLSPolicy(
            name="test",
            source_service="svc-a",
            destination_service="svc-b",
            min_key_size=256,
        )
        result = policy.validate_connection("svc-a", [], 128)
        assert not result.valid
        assert any("key size" in i for i in result.issues)

    def test_unexpected_sans(self):
        policy = MTLSPolicy(
            name="test",
            source_service="svc-a",
            destination_service="svc-b",
            allowed_sans=["svc-a"],
        )
        result = policy.validate_connection("svc-a", ["svc-a", "evil.com"], 256)
        assert not result.valid
        assert any("unexpected SANs" in i for i in result.issues)
