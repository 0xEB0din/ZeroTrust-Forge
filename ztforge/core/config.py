"""
Configuration management for ZeroTrust-Forge.

Loads and validates forge configuration from YAML files, environment
variables, and programmatic overrides.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class TLSConfig:
    """TLS/mTLS configuration block."""

    ca_cert_path: str = ""
    cert_path: str = ""
    key_path: str = ""
    enforce_mtls: bool = True
    min_tls_version: str = "1.3"
    allowed_cipher_suites: list[str] = field(default_factory=lambda: [
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    ])


@dataclass
class MonitoringConfig:
    """Monitoring and anomaly detection configuration."""

    enabled: bool = True
    anomaly_threshold: float = 0.85
    baseline_window_hours: int = 168  # 7 days
    alert_cooldown_seconds: int = 300
    export_format: str = "json"


@dataclass
class SegmentationConfig:
    """Network micro-segmentation defaults."""

    default_deny: bool = True
    max_segment_size: int = 254
    enable_east_west_filtering: bool = True
    allowed_protocols: list[str] = field(default_factory=lambda: ["tcp", "udp", "icmp"])


@dataclass
class ForgeConfig:
    """Root configuration for the ZeroTrust-Forge engine."""

    policy_dir: str = "policies"
    log_level: str = "INFO"
    environment: str = "production"
    trust_score_threshold: float = 0.7
    session_timeout_minutes: int = 30
    tls: TLSConfig = field(default_factory=TLSConfig)
    monitoring: MonitoringConfig = field(default_factory=MonitoringConfig)
    segmentation: SegmentationConfig = field(default_factory=SegmentationConfig)

    @classmethod
    def from_yaml(cls, path: str | Path) -> ForgeConfig:
        """Load configuration from a YAML file.

        Values can be overridden by environment variables prefixed with
        ``ZTFORGE_`` (e.g. ``ZTFORGE_LOG_LEVEL=DEBUG``).
        """
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Config file not found: {path}")

        with open(path) as f:
            raw: dict[str, Any] = yaml.safe_load(f) or {}

        config = cls._build_from_dict(raw)
        config._apply_env_overrides()
        return config

    @classmethod
    def _build_from_dict(cls, data: dict[str, Any]) -> ForgeConfig:
        tls_data = data.pop("tls", {})
        monitoring_data = data.pop("monitoring", {})
        segmentation_data = data.pop("segmentation", {})

        return cls(
            tls=TLSConfig(**tls_data) if tls_data else TLSConfig(),
            monitoring=MonitoringConfig(**monitoring_data) if monitoring_data else MonitoringConfig(),
            segmentation=SegmentationConfig(**segmentation_data) if segmentation_data else SegmentationConfig(),
            **{k: v for k, v in data.items() if k in cls.__dataclass_fields__},
        )

    def _apply_env_overrides(self) -> None:
        """Override top-level config values from environment variables."""
        prefix = "ZTFORGE_"
        for key in self.__dataclass_fields__:
            env_key = f"{prefix}{key.upper()}"
            env_val = os.environ.get(env_key)
            if env_val is not None:
                current = getattr(self, key)
                if isinstance(current, bool):
                    setattr(self, key, env_val.lower() in ("1", "true", "yes"))
                elif isinstance(current, (int, float)):
                    setattr(self, key, type(current)(env_val))
                elif isinstance(current, str):
                    setattr(self, key, env_val)
