from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta, timezone
from ipaddress import IPv4Address

import pytest

from netsentry.models import (
    DeviceState,
    EventType,
    Observation,
    SecurityEvent,
    Severity,
    normalize_mac,
)


# Verify valid MAC formats are normalized to lowercase colon-separated form.
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff"),
        ("AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"),
        ("  AA-BB-CC-DD-EE-FF ", "aa:bb:cc:dd:ee:ff"),
        ("aabb.ccdd.eeff", "aa:bb:cc:dd:ee:ff"),
        ("AABBCCDDEEFF", "aa:bb:cc:dd:ee:ff"),
    ],
)
def test_normalize_mac_valid_formats(raw: str, expected: str) -> None:
    assert normalize_mac(raw) == expected


# Verify malformed or mixed-separator MAC strings raise ValueError.
@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "aa:bb:cc:dd:ee",
        "aa:bb:cc:dd:ee:ff:00",
        "aa:bb:cc:dd:ee:zz",
        "a:bb:cc:dd:ee:ff",
        "aa:bb-cc:dd:ee:ff",
        "aabb.ccdd.eef",
        "not-a-mac",
    ],
)
def test_normalize_mac_rejects_invalid_formats(invalid: str) -> None:
    with pytest.raises(ValueError, match="Invalid MAC address"):
        normalize_mac(invalid)


# Verify Observation normalizes MAC/hostname and converts non-UTC datetimes to UTC.
def test_observation_normalizes_mac_and_converts_timezone_to_utc() -> None:
    tr_tz = timezone(timedelta(hours=3))
    local_time = datetime(2026, 12, 14, 18, 0, 0, tzinfo=tr_tz)

    obs = Observation(
        ip=IPv4Address("192.168.1.20"),
        mac="AA-BB-CC-DD-EE-FF",
        seen_at=local_time,
        hostname="  phone.local  ",
        open_ports=frozenset({80, 443}),
    )

    assert obs.mac == "aa:bb:cc:dd:ee:ff"
    assert obs.seen_at.tzinfo is UTC
    assert obs.seen_at == datetime(2026, 12, 14, 15, 0, 0, tzinfo=UTC)
    assert obs.hostname == "phone.local"
    assert obs.open_ports == frozenset({80, 443})


# Verify whitespace-only hostnames are stored as None.
def test_observation_blank_hostname_becomes_none() -> None:
    obs = Observation(
        ip=IPv4Address("192.168.1.20"),
        mac="aa:bb:cc:dd:ee:ff",
        seen_at=datetime(2026, 12, 14, 15, 0, tzinfo=UTC),
        hostname="   ",
    )

    assert obs.hostname is None


# Verify naive datetimes without timezone info are rejected.
def test_observation_rejects_naive_datetime() -> None:
    with pytest.raises(ValueError, match="seen_at must be timezone-aware"):
        Observation(
            ip=IPv4Address("192.168.1.20"),
            mac="aa:bb:cc:dd:ee:ff",
            seen_at=datetime(2026, 12, 14, 15, 0, 0),
        )


# Verify out-of-range port numbers raise ValueError.
@pytest.mark.parametrize("bad_port", [0, -1, 65536])
def test_observation_rejects_invalid_ports(bad_port: int) -> None:
    with pytest.raises(ValueError, match="Port out of range"):
        Observation(
            ip=IPv4Address("192.168.1.20"),
            mac="aa:bb:cc:dd:ee:ff",
            seen_at=datetime(2026, 12, 14, 15, 0, tzinfo=UTC),
            open_ports=frozenset({bad_port}),
        )


# Verify frozen Observation instances cannot be mutated after creation.
def test_observation_is_immutable() -> None:
    obs = Observation(
        ip=IPv4Address("192.168.1.20"),
        mac="aa:bb:cc:dd:ee:ff",
        seen_at=datetime(2026, 12, 14, 15, 0, tzinfo=UTC),
    )

    with pytest.raises(FrozenInstanceError):
        obs.mac = "11:22:33:44:55:66"  # type: ignore[misc]


# Verify DeviceState normalizes fields and rejects negative missed_scans.
def test_device_state_validates_fields() -> None:
    now = datetime(2026, 12, 14, 15, 0, tzinfo=UTC)
    device = DeviceState(
        mac="AABB.CCDD.EEFF",
        ip=IPv4Address("192.168.1.1"),
        first_seen=now,
        last_seen=now,
        label="  Router ",
        known=True,
    )

    assert device.mac == "aa:bb:cc:dd:ee:ff"
    assert device.label == "Router"
    assert device.known is True

    with pytest.raises(ValueError, match="missed_scans must be >= 0"):
        DeviceState(
            mac="aa:bb:cc:dd:ee:ff",
            ip=IPv4Address("192.168.1.1"),
            first_seen=now,
            last_seen=now,
            missed_scans=-1,
        )


# Verify SecurityEvent normalizes MAC and rejects blank subject or message.
def test_security_event_validates_and_normalizes() -> None:
    now = datetime(2026, 12, 14, 15, 0, tzinfo=UTC)
    event = SecurityEvent(
        event_type=EventType.GATEWAY_MAC_CHANGED,
        severity=Severity.CRITICAL,
        subject="192.168.1.1",
        message="Gateway MAC changed",
        occurred_at=now,
        mac="AA:BB:CC:DD:EE:FF",
        ip=IPv4Address("192.168.1.1"),
        details=(("previous_mac", "11:22:33:44:55:66"),),
    )

    assert event.mac == "aa:bb:cc:dd:ee:ff"
    assert event.severity == Severity.CRITICAL
    assert event.event_type == EventType.GATEWAY_MAC_CHANGED

    with pytest.raises(ValueError, match="subject must not be empty"):
        SecurityEvent(
            event_type=EventType.NEW_DEVICE,
            severity=Severity.WARNING,
            subject="  ",
            message="New device",
            occurred_at=now,
        )

    with pytest.raises(ValueError, match="message must not be empty"):
        SecurityEvent(
            event_type=EventType.NEW_DEVICE,
            severity=Severity.WARNING,
            subject="aa:bb:cc:dd:ee:ff",
            message=" ",
            occurred_at=now,
        )
