"""Core immutable domain models and boundary validators for NetSentry."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from ipaddress import IPv4Address

_COLON_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
_DASH_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}$")
_DOT_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}$")
_COMPACT_MAC_RE = re.compile(r"^[0-9a-fA-F]{12}$")


class Severity(StrEnum):
    """Alert severity levels."""

    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


class EventType(StrEnum):
    """Security and inventory change event types."""

    NEW_DEVICE = "NEW_DEVICE"
    UNKNOWN_DEVICE = "UNKNOWN_DEVICE"
    DEVICE_OFFLINE = "DEVICE_OFFLINE"
    IP_CHANGED = "IP_CHANGED"
    MAC_CHANGED_FOR_IP = "MAC_CHANGED_FOR_IP"
    GATEWAY_MAC_CHANGED = "GATEWAY_MAC_CHANGED"
    RISKY_PORT_OPENED = "RISKY_PORT_OPENED"


# Convert common MAC address formats to lowercase aa:bb:cc:dd:ee:ff and reject invalid ones.
def normalize_mac(mac: str) -> str:
    """Normalize a 48-bit MAC address to lowercase colon-separated form (aa:bb:cc:dd:ee:ff)."""
    cleaned = mac.strip()
    if not (
        _COLON_MAC_RE.match(cleaned)
        or _DASH_MAC_RE.match(cleaned)
        or _DOT_MAC_RE.match(cleaned)
        or _COMPACT_MAC_RE.match(cleaned)
    ):
        raise ValueError(f"Invalid MAC address: {mac!r}")

    hex_digits = re.sub(r"[:.-]", "", cleaned).lower()
    return ":".join(hex_digits[i : i + 2] for i in range(0, 12, 2))


# Ensure a datetime has timezone info and convert it to UTC.
def _ensure_utc(value: datetime, field_name: str) -> datetime:
    """Validate that a datetime is timezone-aware and convert it to UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware")
    return value.astimezone(UTC)


# Trim optional strings and turn whitespace-only values into None.
def _normalize_optional_text(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped if stripped else None


# Verify all port numbers fall within the valid TCP/UDP range (1-65535).
def _validate_ports(ports: frozenset[int]) -> None:
    for port in ports:
        if not (1 <= port <= 65535):
            raise ValueError(f"Port out of range (1-65535): {port}")


@dataclass(frozen=True)
class Observation:
    """A single device sighting returned by a scanner."""

    ip: IPv4Address
    mac: str
    seen_at: datetime
    hostname: str | None = None
    open_ports: frozenset[int] = frozenset()

    # Normalize MAC/hostname and enforce UTC timestamp and valid ports on creation.
    def __post_init__(self) -> None:
        object.__setattr__(self, "mac", normalize_mac(self.mac))
        object.__setattr__(self, "seen_at", _ensure_utc(self.seen_at, "seen_at"))
        object.__setattr__(self, "hostname", _normalize_optional_text(self.hostname))
        _validate_ports(self.open_ports)


@dataclass(frozen=True)
class DeviceState:
    """Persisted inventory state of a known or seen device."""

    mac: str
    ip: IPv4Address
    first_seen: datetime
    last_seen: datetime
    hostname: str | None = None
    vendor: str | None = None
    mac_randomized: bool = False
    known: bool = False
    label: str | None = None
    missed_scans: int = 0
    online: bool = True
    open_ports: frozenset[int] = frozenset()

    # Normalize device fields and check timestamps, missed scan count, and ports.
    def __post_init__(self) -> None:
        object.__setattr__(self, "mac", normalize_mac(self.mac))
        object.__setattr__(self, "first_seen", _ensure_utc(self.first_seen, "first_seen"))
        object.__setattr__(self, "last_seen", _ensure_utc(self.last_seen, "last_seen"))
        object.__setattr__(self, "hostname", _normalize_optional_text(self.hostname))
        object.__setattr__(self, "vendor", _normalize_optional_text(self.vendor))
        object.__setattr__(self, "label", _normalize_optional_text(self.label))
        if self.missed_scans < 0:
            raise ValueError("missed_scans must be >= 0")
        _validate_ports(self.open_ports)


@dataclass(frozen=True)
class SecurityEvent:
    """A security or inventory change event emitted by diff/detectors."""

    event_type: EventType
    severity: Severity
    subject: str
    message: str
    occurred_at: datetime
    mac: str | None = None
    ip: IPv4Address | None = None
    details: tuple[tuple[str, str], ...] = ()

    # Ensure event text is non-empty, timestamp is UTC, and optional MAC is normalized.
    def __post_init__(self) -> None:
        if not self.subject.strip():
            raise ValueError("subject must not be empty")
        if not self.message.strip():
            raise ValueError("message must not be empty")
        object.__setattr__(self, "occurred_at", _ensure_utc(self.occurred_at, "occurred_at"))
        if self.mac is not None:
            object.__setattr__(self, "mac", normalize_mac(self.mac))
