"""Pure snapshot diffing logic for tracking device inventory transitions."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address

from netsentry.enrich import EnrichedObservation
from netsentry.models import (
    DeviceState,
    EventType,
    Observation,
    SecurityEvent,
    Severity,
    normalize_mac,
)


@dataclass(frozen=True)
class IpChange:
    """Represents a known MAC moving from one IPv4 address to another."""

    mac: str
    old_ip: IPv4Address
    new_ip: IPv4Address


@dataclass(frozen=True)
class PortOpening:
    """Represents ports newly observed as open on a device."""

    mac: str
    ip: IPv4Address
    ports: frozenset[int]


@dataclass(frozen=True)
class DiffResult:
    """Structured output of comparing previous device state against a new scan."""

    updated_devices: dict[str, DeviceState]
    seen_macs: frozenset[str]
    new_macs: frozenset[str]
    offline_macs: frozenset[str]
    ip_changes: tuple[IpChange, ...]
    port_openings: tuple[PortOpening, ...]
    ip_mac_map: dict[IPv4Address, tuple[str, ...]]
    events: tuple[SecurityEvent, ...]


# Ensure the injected scan timestamp is timezone-aware and normalized to UTC.
def _require_utc(scan_time: datetime) -> datetime:
    if scan_time.tzinfo is None or scan_time.utcoffset() is None:
        raise ValueError("scan_time must be timezone-aware")
    return scan_time.astimezone(UTC)


# Merge duplicate observations for the same MAC within a single scan while tracking IP sightings.
def _group_observations(
    observations: Sequence[EnrichedObservation],
) -> tuple[dict[str, EnrichedObservation], dict[IPv4Address, tuple[str, ...]]]:
    by_mac: dict[str, EnrichedObservation] = {}
    ip_macs: dict[IPv4Address, list[str]] = {}

    for item in observations:
        obs = item.observation
        macs_for_ip = ip_macs.setdefault(obs.ip, [])
        if obs.mac not in macs_for_ip:
            macs_for_ip.append(obs.mac)

        existing = by_mac.get(obs.mac)
        if existing is None:
            by_mac[obs.mac] = item
            continue

        prev_obs = existing.observation
        merged_ports = prev_obs.open_ports | obs.open_ports
        latest_obs = obs if obs.seen_at >= prev_obs.seen_at else prev_obs
        merged_obs = Observation(
            ip=latest_obs.ip,
            mac=obs.mac,
            seen_at=latest_obs.seen_at,
            hostname=obs.hostname if obs.hostname is not None else prev_obs.hostname,
            open_ports=merged_ports,
        )
        by_mac[obs.mac] = EnrichedObservation(
            observation=merged_obs,
            mac_randomized=item.mac_randomized,
            vendor=item.vendor if item.vendor is not None else existing.vendor,
        )

    return by_mac, {ip: tuple(macs) for ip, macs in ip_macs.items()}


# Compare previous device states with current observations and emit inventory change events.
def diff_snapshot(
    previous_devices: Mapping[str, DeviceState],
    observations: Sequence[EnrichedObservation],
    scan_time: datetime,
    offline_after_missed_scans: int = 3,
) -> DiffResult:
    """Compute updated device inventory states and basic inventory events without side effects."""
    if offline_after_missed_scans < 1:
        raise ValueError("offline_after_missed_scans must be >= 1")

    utc_scan_time = _require_utc(scan_time)
    normalized_prev: dict[str, DeviceState] = {
        normalize_mac(mac): state for mac, state in previous_devices.items()
    }
    observed_by_mac, ip_mac_map = _group_observations(observations)

    updated_devices: dict[str, DeviceState] = {}
    new_macs: set[str] = set()
    offline_macs: set[str] = set()
    ip_changes: list[IpChange] = []
    port_openings: list[PortOpening] = []
    events: list[SecurityEvent] = []

    for mac, enriched in observed_by_mac.items():
        obs = enriched.observation
        prev = normalized_prev.get(mac)

        if prev is None:
            new_macs.add(mac)
            updated_devices[mac] = DeviceState(
                mac=mac,
                ip=obs.ip,
                first_seen=obs.seen_at,
                last_seen=obs.seen_at,
                hostname=obs.hostname,
                vendor=enriched.vendor,
                mac_randomized=enriched.mac_randomized,
                known=False,
                label=None,
                missed_scans=0,
                online=True,
                open_ports=obs.open_ports,
            )
            if obs.open_ports:
                port_openings.append(PortOpening(mac=mac, ip=obs.ip, ports=obs.open_ports))
            events.append(
                SecurityEvent(
                    event_type=EventType.NEW_DEVICE,
                    severity=Severity.WARNING,
                    subject=mac,
                    message=f"New device detected at {obs.ip} ({mac})",
                    occurred_at=utc_scan_time,
                    mac=mac,
                    ip=obs.ip,
                    details=(("ip", str(obs.ip)),),
                )
            )
            continue

        if prev.ip != obs.ip:
            ip_changes.append(IpChange(mac=mac, old_ip=prev.ip, new_ip=obs.ip))
            events.append(
                SecurityEvent(
                    event_type=EventType.IP_CHANGED,
                    severity=Severity.INFO,
                    subject=mac,
                    message=f"Device {mac} changed IP from {prev.ip} to {obs.ip}",
                    occurred_at=utc_scan_time,
                    mac=mac,
                    ip=obs.ip,
                    details=(("old_ip", str(prev.ip)), ("new_ip", str(obs.ip))),
                )
            )

        newly_opened = obs.open_ports - prev.open_ports
        if newly_opened:
            port_openings.append(PortOpening(mac=mac, ip=obs.ip, ports=newly_opened))

        updated_devices[mac] = DeviceState(
            mac=mac,
            ip=obs.ip,
            first_seen=prev.first_seen,
            last_seen=obs.seen_at,
            hostname=obs.hostname if obs.hostname is not None else prev.hostname,
            vendor=enriched.vendor if enriched.vendor is not None else prev.vendor,
            mac_randomized=enriched.mac_randomized,
            known=prev.known,
            label=prev.label,
            missed_scans=0,
            online=True,
            open_ports=obs.open_ports,
        )

    for mac, prev in normalized_prev.items():
        if mac in observed_by_mac:
            continue

        missed = prev.missed_scans + 1
        went_offline = prev.online and missed >= offline_after_missed_scans
        online = False if went_offline else prev.online

        if went_offline:
            offline_macs.add(mac)
            events.append(
                SecurityEvent(
                    event_type=EventType.DEVICE_OFFLINE,
                    severity=Severity.INFO,
                    subject=mac,
                    message=f"Device {mac} ({prev.ip}) went offline after {missed} missed scans",
                    occurred_at=utc_scan_time,
                    mac=mac,
                    ip=prev.ip,
                    details=(("missed_scans", str(missed)),),
                )
            )

        updated_devices[mac] = DeviceState(
            mac=mac,
            ip=prev.ip,
            first_seen=prev.first_seen,
            last_seen=prev.last_seen,
            hostname=prev.hostname,
            vendor=prev.vendor,
            mac_randomized=prev.mac_randomized,
            known=prev.known,
            label=prev.label,
            missed_scans=missed,
            online=online,
            open_ports=prev.open_ports,
        )

    return DiffResult(
        updated_devices=updated_devices,
        seen_macs=frozenset(observed_by_mac.keys()),
        new_macs=frozenset(new_macs),
        offline_macs=frozenset(offline_macs),
        ip_changes=tuple(ip_changes),
        port_openings=tuple(port_openings),
        ip_mac_map=ip_mac_map,
        events=tuple(events),
    )
