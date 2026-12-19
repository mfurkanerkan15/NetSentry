from __future__ import annotations

from ipaddress import IPv4Network
from pathlib import Path

import pytest

from netsentry.config import ConfigError, load_settings, mask_mac


# Verify load_settings returns defaults when no YAML path is provided.
def test_load_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETSENTRY_TELEGRAM_TOKEN", raising=False)
    monkeypatch.delenv("NETSENTRY_TELEGRAM_CHAT_ID", raising=False)
    monkeypatch.delenv("NETSENTRY_DISCORD_WEBHOOK", raising=False)

    settings = load_settings()

    assert settings.scan.target == IPv4Network("192.168.1.0/24")
    assert settings.scan.offline_after_missed_scans == 3
    assert settings.alerts.cooldown_minutes == 30
    assert settings.privacy.mask_macs_in_logs is True
    assert settings.telegram_token is None


# Verify load_settings parses YAML values and overlays secrets from environment variables.
def test_load_settings_from_yaml_and_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = tmp_path / "netsentry.yaml"
    cfg.write_text(
        """
db_path: data/test.db
scan:
  target: 10.0.0.0/24
  interval_seconds: 30
  offline_after_missed_scans: 5
  risky_ports: [23, 3389]
alerts:
  cooldown_minutes: 15
  telegram:
    enabled: true
privacy:
  mask_macs_in_logs: false
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("NETSENTRY_TELEGRAM_TOKEN", "secret-token")
    monkeypatch.setenv("NETSENTRY_TELEGRAM_CHAT_ID", "123456")

    settings = load_settings(cfg)

    assert settings.db_path == Path("data/test.db")
    assert settings.scan.target == IPv4Network("10.0.0.0/24")
    assert settings.scan.interval_seconds == 30
    assert settings.scan.offline_after_missed_scans == 5
    assert settings.scan.risky_ports == frozenset({23, 3389})
    assert settings.alerts.cooldown_minutes == 15
    assert settings.alerts.telegram.enabled is True
    assert settings.privacy.mask_macs_in_logs is False
    assert settings.telegram_token is not None
    assert settings.telegram_token.get_secret_value() == "secret-token"
    assert settings.telegram_chat_id == "123456"


# Verify secrets placed inside a YAML file are rejected with ConfigError.
def test_load_settings_rejects_secrets_in_yaml(tmp_path: Path) -> None:
    cfg = tmp_path / "bad.yaml"
    cfg.write_text("discord_webhook: https://example.com/hook\n", encoding="utf-8")

    with pytest.raises(ConfigError, match="must be set via environment variables"):
        load_settings(cfg)


# Verify missing config paths and out-of-range ports raise ConfigError.
def test_load_settings_errors(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="Config file not found"):
        load_settings(tmp_path / "missing.yaml")

    bad_ports = tmp_path / "bad_ports.yaml"
    bad_ports.write_text("scan:\n  risky_ports: [70000]\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid configuration"):
        load_settings(bad_ports)


# Verify mask_mac masks middle octets when enabled and leaves normalized MAC intact when disabled.
def test_mask_mac_behavior() -> None:
    assert mask_mac("AA-BB-CC-DD-EE-FF", enabled=True) == "aa:bb:**:**:**:ff"
    assert mask_mac("AA-BB-CC-DD-EE-FF", enabled=False) == "aa:bb:cc:dd:ee:ff"
