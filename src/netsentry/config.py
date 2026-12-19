"""Configuration models, YAML loader, and environment-backed secrets for NetSentry."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from netsentry.models import normalize_mac


class ConfigError(ValueError):
    """Raised when configuration loading or validation fails."""


class ScanSettings(BaseModel):
    """Network scanning and detection thresholds."""

    target: IPv4Network = IPv4Network("192.168.1.0/24")
    gateway_ip: IPv4Address | None = None
    interval_seconds: int = Field(default=60, ge=5)
    offline_after_missed_scans: int = Field(default=3, ge=1)
    risky_ports: frozenset[int] = frozenset({21, 23, 445, 3389})

    # Validate that all configured risky ports are in the valid TCP range (1-65535).
    @field_validator("risky_ports")
    @classmethod
    def _validate_risky_ports(cls, value: frozenset[int]) -> frozenset[int]:
        for port in value:
            if not (1 <= port <= 65535):
                raise ValueError(f"Port out of range (1-65535): {port}")
        return value


class TelegramSettings(BaseModel):
    """Telegram notification toggle (credentials are loaded from env vars only)."""

    enabled: bool = False


class DiscordSettings(BaseModel):
    """Discord webhook toggle (webhook URL is loaded from env vars only)."""

    enabled: bool = False


class AlertsSettings(BaseModel):
    """Alerting and deduplication settings."""

    cooldown_minutes: int = Field(default=30, ge=0)
    telegram: TelegramSettings = Field(default_factory=TelegramSettings)
    discord: DiscordSettings = Field(default_factory=DiscordSettings)


class PrivacySettings(BaseModel):
    """Privacy controls for logging and output."""

    mask_macs_in_logs: bool = True


class Settings(BaseSettings):
    """Top-level NetSentry settings combining YAML defaults with NETSENTRY_* env vars."""

    model_config = SettingsConfigDict(
        env_prefix="NETSENTRY_",
        env_nested_delimiter="__",
        extra="ignore",
    )

    db_path: Path = Path("netsentry.db")
    scan: ScanSettings = Field(default_factory=ScanSettings)
    alerts: AlertsSettings = Field(default_factory=AlertsSettings)
    privacy: PrivacySettings = Field(default_factory=PrivacySettings)

    telegram_token: SecretStr | None = None
    telegram_chat_id: str | None = None
    discord_webhook: SecretStr | None = None


# Mask the middle octets of a MAC address when log masking is enabled.
def mask_mac(mac: str, enabled: bool = True) -> str:
    """Return a masked MAC address (aa:bb:**:**:**:ff) if masking is enabled."""
    normalized = normalize_mac(mac)
    if not enabled:
        return normalized
    parts = normalized.split(":")
    return f"{parts[0]}:{parts[1]}:**:**:**:{parts[5]}"


# Strip secret fields from YAML dictionaries so secrets can only come from env vars.
def _reject_secrets_in_yaml(data: dict[str, Any], path: Path) -> None:
    forbidden = {"telegram_token", "telegram_chat_id", "discord_webhook"}
    present = forbidden & set(data.keys())
    if present:
        keys = ", ".join(sorted(present))
        raise ConfigError(f"Secrets ({keys}) must be set via environment variables, not in {path}")


# Load Settings from an optional YAML file and overlay NETSENTRY_* environment variables.
def load_settings(config_path: Path | None = None) -> Settings:
    """Load configuration from YAML (if provided) and apply environment variable overrides."""
    yaml_data: dict[str, Any] = {}
    if config_path is not None:
        if not config_path.is_file():
            raise ConfigError(f"Config file not found: {config_path}")
        try:
            loaded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise ConfigError(f"Invalid YAML in {config_path}: {exc}") from exc

        if loaded is not None:
            if not isinstance(loaded, dict):
                raise ConfigError(f"Config root in {config_path} must be a mapping")
            _reject_secrets_in_yaml(loaded, config_path)
            yaml_data = loaded

    env_settings = Settings()
    merged = {
        **yaml_data,
        "telegram_token": env_settings.telegram_token,
        "telegram_chat_id": env_settings.telegram_chat_id,
        "discord_webhook": env_settings.discord_webhook,
    }
    try:
        return Settings.model_validate(merged)
    except Exception as exc:
        raise ConfigError(f"Invalid configuration: {exc}") from exc
