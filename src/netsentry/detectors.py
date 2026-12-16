"""Pure security detectors for rogue devices, ARP spoofing, and risky open ports."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address

from netsentry.diff import DiffResult, diff_snapshot
from netsentry.enrich import EnrichedObservation
from netsentry.models import DeviceState, EventType, SecurityEvent, Severity, normalize_mac

DEFAULT_RISKY_PORTS: frozenset[int] = frozenset({21, 23, 445, 3389})


@dataclass(frozen=True)
class ScanAnalysis:
    """Combined pure analysis output containing updated inventory, gateway MAC, and all events."""

    diff: DiffResult
    events: tuple[SecurityEvent, ...]
    gateway_mac: str | None


# Normalize detector timestamp to UTC and reject naive datetimes.
def _require_utc(occurred_at: datetime) -> datetime:
    if occurred_at.tzinfo is None or occurred_at.utcoffset() is None:
        raise ValueError("occurred_at must be timezone-aware")
    return occurred_at.astimezone(UTC)


# Emit UNKNOWN_DEVICE events for previously seen online devices not marked as known.
def detect_unknown_devices(
    diff_result: DiffResult,
    occurred_at: datetime,
) -> list[SecurityEvent]:
    """Flag seen devices that exist in inventory and are still not labelled known."""
    utc_time = _require_utc(occurred_at)
    events: list[SecurityEvent] = []

    for mac in sorted(diff_result.seen_macs):
        if mac in diff_result.new_macs:
            continue
        device = diff_result.updated_devices[mac]
        if not device.known:
            events.append(
                SecurityEvent(
                    event_type=EventType.UNKNOWN_DEVICE,
                    severity=Severity.WARNING,
                    subject=mac,
                    message=f"Unknown device active at {device.ip} ({mac})",
                    occurred_at=utc_time,
                    mac=mac,
                    ip=device.ip,
                    details=(("ip", str(device.ip)),),
                )
            )

    return events


# Detect IP-to-MAC conflicts across scans or duplicate claims, plus gateway MAC changes.
def detect_arp_spoofing(
    previous_devices: Mapping[str, DeviceState],
    diff_result: DiffResult,
    occurred_at: datetime,
    gateway_ip: IPv4Address | None = None,
    baseline_gateway_mac: str | None = None,
) -> tuple[list[SecurityEvent], str | None]:
    """Detect MAC_CHANGED_FOR_IP conflicts and GATEWAY_MAC_CHANGED anomalies."""
    utc_time = _require_utc(occurred_at)
    events: list[SecurityEvent] = []

    prev_ip_to_mac: dict[IPv4Address, str] = {}
    for mac, state in previous_devices.items():
        prev_ip_to_mac.setdefault(state.ip, normalize_mac(mac))

    reported_conflicts: set[tuple[IPv4Address, str]] = set()
    for ip, observed_macs in diff_result.ip_mac_map.items():
        if len(observed_macs) > 1:
            expected_mac = prev_ip_to_mac.get(ip, observed_macs[0])
            for observed_mac in observed_macs:
                if observed_mac != expected_mac and (ip, observed_mac) not in reported_conflicts:
                    reported_conflicts.add((ip, observed_mac))
                    events.append(
                        SecurityEvent(
                            event_type=EventType.MAC_CHANGED_FOR_IP,
                            severity=Severity.CRITICAL,
                            subject=str(ip),
                            message=(
                                f"IP {ip} claimed by {observed_mac} (previously {expected_mac})"
                            ),
                            occurred_at=utc_time,
                            mac=observed_mac,
                            ip=ip,
                            details=(
                                ("expected_mac", expected_mac),
                                ("observed_mac", observed_mac),
                            ),
                        )
                    )
            continue

        observed_mac = observed_macs[0]
        previous_mac = prev_ip_to_mac.get(ip)
        if (
            previous_mac is not None
            and previous_mac != observed_mac
            and (ip, observed_mac) not in reported_conflicts
        ):
            reported_conflicts.add((ip, observed_mac))
            events.append(
                SecurityEvent(
                    event_type=EventType.MAC_CHANGED_FOR_IP,
                    severity=Severity.CRITICAL,
                    subject=str(ip),
                    message=f"IP {ip} moved from MAC {previous_mac} to {observed_mac}",
                    occurred_at=utc_time,
                    mac=observed_mac,
                    ip=ip,
                    details=(
                        ("expected_mac", previous_mac),
                        ("observed_mac", observed_mac),
                    ),
                )
            )

    normalized_baseline = (
        normalize_mac(baseline_gateway_mac) if baseline_gateway_mac is not None else None
    )
    resolved_gateway_mac = normalized_baseline

    if gateway_ip is not None:
        gateway_macs = diff_result.ip_mac_map.get(gateway_ip, ())
        if normalized_baseline is None:
            if len(gateway_macs) == 1:
                resolved_gateway_mac = gateway_macs[0]
        else:
            for observed_mac in gateway_macs:
                if observed_mac != normalized_baseline:
                    events.append(
                        SecurityEvent(
                            event_type=EventType.GATEWAY_MAC_CHANGED,
                            severity=Severity.CRITICAL,
                            subject=str(gateway_ip),
                            message=(
                                f"Gateway {gateway_ip} MAC changed from "
                                f"{normalized_baseline} to {observed_mac}"
                            ),
                            occurred_at=utc_time,
                            mac=observed_mac,
                            ip=gateway_ip,
                            details=(
                                ("baseline_mac", normalized_baseline),
                                ("observed_mac", observed_mac),
                            ),
                        )
                    )

    return events, resolved_gateway_mac


# Emit RISKY_PORT_OPENED events when newly observed ports intersect the configured risky set.
def detect_risky_ports(
    diff_result: DiffResult,
    occurred_at: datetime,
    risky_ports: frozenset[int] = DEFAULT_RISKY_PORTS,
) -> list[SecurityEvent]:
    """Flag devices that newly exposed any port in risky_ports."""
    utc_time = _require_utc(occurred_at)
    events: list[SecurityEvent] = []

    for opening in diff_result.port_openings:
        matched_ports = sorted(opening.ports & risky_ports)
        if not matched_ports:
            continue
        port_list = ", ".join(str(port) for port in matched_ports)
        events.append(
            SecurityEvent(
                event_type=EventType.RISKY_PORT_OPENED,
                severity=Severity.WARNING,
                subject=opening.mac,
                message=f"Risky port(s) opened on {opening.ip} ({opening.mac}): {port_list}",
                occurred_at=utc_time,
                mac=opening.mac,
                ip=opening.ip,
                details=(("ports", ",".join(str(port) for port in matched_ports)),),
            )
        )

    return events


# Run snapshot diffing and all pure security detectors in a single deterministic pipeline.
def analyze_scan(
    previous_devices: Mapping[str, DeviceState],
    observations: Sequence[EnrichedObservation],
    scan_time: datetime,
    offline_after_missed_scans: int = 3,
    gateway_ip: IPv4Address | None = None,
    baseline_gateway_mac: str | None = None,
    risky_ports: frozenset[int] = DEFAULT_RISKY_PORTS,
) -> ScanAnalysis:
    """Execute diff_snapshot followed by rogue, spoofing, and risky-port detectors."""
    diff_result = diff_snapshot(
        previous_devices=previous_devices,
        observations=observations,
        scan_time=scan_time,
        offline_after_missed_scans=offline_after_missed_scans,
    )
    unknown_events = detect_unknown_devices(diff_result, occurred_at=scan_time)
    spoof_events, resolved_gateway_mac = detect_arp_spoofing(
        previous_devices=previous_devices,
        diff_result=diff_result,
        occurred_at=scan_time,
        gateway_ip=gateway_ip,
        baseline_gateway_mac=baseline_gateway_mac,
    )
    risky_port_events = detect_risky_ports(
        diff_result,
        occurred_at=scan_time,
        risky_ports=risky_ports,
    )

    all_events = (
        *diff_result.events,
        *unknown_events,
        *spoof_events,
        *risky_port_events,
    )
    return ScanAnalysis(
        diff=diff_result,
        events=all_events,
        gateway_mac=resolved_gateway_mac,
    )
