from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address

import pytest

from netsentry.detectors import analyze_scan, detect_arp_spoofing
from netsentry.diff import diff_snapshot
from netsentry.enrich import EnrichedObservation, enrich_observation
from netsentry.models import DeviceState, EventType, Observation, Severity

T0 = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)


# Build an EnrichedObservation helper for detector unit tests.
def _obs(
    ip: str,
    mac: str,
    seen_at: datetime = T0,
    ports: frozenset[int] = frozenset(),
) -> EnrichedObservation:
    return enrich_observation(
        Observation(
            ip=IPv4Address(ip),
            mac=mac,
            seen_at=seen_at,
            open_ports=ports,
        )
    )


# Verify a new unknown device triggers NEW_DEVICE first and UNKNOWN_DEVICE on later scans.
def test_unknown_device_fires_on_subsequent_scans_until_labelled_known() -> None:
    mac = "b8:27:eb:00:00:01"

    first = analyze_scan({}, [_obs("192.168.1.20", mac)], scan_time=T0)
    assert [e.event_type for e in first.events] == [EventType.NEW_DEVICE]

    second = analyze_scan(
        first.diff.updated_devices,
        [_obs("192.168.1.20", mac, seen_at=T0 + timedelta(minutes=1))],
        scan_time=T0 + timedelta(minutes=1),
    )
    assert [e.event_type for e in second.events] == [EventType.UNKNOWN_DEVICE]
    assert second.events[0].severity == Severity.WARNING

    known_devices = {
        mac: DeviceState(
            mac=mac,
            ip=IPv4Address("192.168.1.20"),
            first_seen=T0,
            last_seen=T0 + timedelta(minutes=1),
            known=True,
        )
    }
    third = analyze_scan(
        known_devices,
        [_obs("192.168.1.20", mac, seen_at=T0 + timedelta(minutes=2))],
        scan_time=T0 + timedelta(minutes=2),
    )
    assert third.events == ()


# Verify MAC_CHANGED_FOR_IP fires as CRITICAL when an IP is claimed by a different MAC.
def test_detects_mac_changed_for_ip_across_scans() -> None:
    prev = {
        "00:11:22:33:44:55": DeviceState(
            mac="00:11:22:33:44:55",
            ip=IPv4Address("192.168.1.50"),
            first_seen=T0,
            last_seen=T0,
            known=True,
        )
    }

    analysis = analyze_scan(
        prev,
        [_obs("192.168.1.50", "00:de:ad:be:ef:01", seen_at=T0 + timedelta(minutes=1))],
        scan_time=T0 + timedelta(minutes=1),
    )

    spoof_events = [e for e in analysis.events if e.event_type == EventType.MAC_CHANGED_FOR_IP]
    assert len(spoof_events) == 1
    assert spoof_events[0].severity == Severity.CRITICAL
    assert spoof_events[0].ip == IPv4Address("192.168.1.50")


# Verify duplicate IPs claimed by two MACs in the same scan trigger MAC_CHANGED_FOR_IP.
def test_detects_duplicate_ip_in_single_scan() -> None:
    real_mac = "00:11:22:33:44:55"
    attacker_mac = "00:de:ad:be:ef:99"
    prev = {
        real_mac: DeviceState(
            mac=real_mac,
            ip=IPv4Address("192.168.1.10"),
            first_seen=T0,
            last_seen=T0,
            known=True,
        )
    }

    analysis = analyze_scan(
        prev,
        [
            _obs("192.168.1.10", real_mac, seen_at=T0 + timedelta(minutes=1)),
            _obs("192.168.1.10", attacker_mac, seen_at=T0 + timedelta(minutes=1)),
        ],
        scan_time=T0 + timedelta(minutes=1),
    )

    spoof_events = [e for e in analysis.events if e.event_type == EventType.MAC_CHANGED_FOR_IP]
    assert len(spoof_events) == 1
    assert spoof_events[0].severity == Severity.CRITICAL
    assert spoof_events[0].mac == attacker_mac


# Verify gateway baseline is captured when absent and GATEWAY_MAC_CHANGED fires on change.
def test_detects_gateway_mac_change() -> None:
    gateway_ip = IPv4Address("192.168.1.1")
    legit_gw_mac = "50:c7:bf:00:00:01"
    rogue_gw_mac = "00:de:ad:00:00:02"

    initial = analyze_scan(
        {},
        [_obs("192.168.1.1", legit_gw_mac)],
        scan_time=T0,
        gateway_ip=gateway_ip,
    )
    assert initial.gateway_mac == legit_gw_mac

    spoofed = analyze_scan(
        initial.diff.updated_devices,
        [_obs("192.168.1.1", rogue_gw_mac, seen_at=T0 + timedelta(minutes=1))],
        scan_time=T0 + timedelta(minutes=1),
        gateway_ip=gateway_ip,
        baseline_gateway_mac=initial.gateway_mac,
    )

    gw_events = [e for e in spoofed.events if e.event_type == EventType.GATEWAY_MAC_CHANGED]
    assert len(gw_events) == 1
    assert gw_events[0].severity == Severity.CRITICAL
    assert gw_events[0].mac == rogue_gw_mac
    assert spoofed.gateway_mac == legit_gw_mac


# Verify RISKY_PORT_OPENED fires only for newly opened risky ports and ignores safe ports.
def test_detects_risky_ports_only_when_newly_opened() -> None:
    mac = "b8:27:eb:00:00:01"
    prev = {
        mac: DeviceState(
            mac=mac,
            ip=IPv4Address("192.168.1.30"),
            first_seen=T0,
            last_seen=T0,
            known=True,
            open_ports=frozenset({80}),
        )
    }

    opened = analyze_scan(
        prev,
        [
            _obs(
                "192.168.1.30",
                mac,
                seen_at=T0 + timedelta(minutes=1),
                ports=frozenset({23, 80, 443, 3389}),
            )
        ],
        scan_time=T0 + timedelta(minutes=1),
    )

    risky_events = [e for e in opened.events if e.event_type == EventType.RISKY_PORT_OPENED]
    assert len(risky_events) == 1
    assert risky_events[0].severity == Severity.WARNING
    assert ("ports", "23,3389") in risky_events[0].details

    steady = analyze_scan(
        opened.diff.updated_devices,
        [
            _obs(
                "192.168.1.30",
                mac,
                seen_at=T0 + timedelta(minutes=2),
                ports=frozenset({23, 80, 443, 3389}),
            )
        ],
        scan_time=T0 + timedelta(minutes=2),
    )
    assert steady.events == ()


# Verify randomized MAC devices with unknown vendor do not trigger false spoofing or port alerts.
def test_randomized_mac_handled_cleanly_without_suspicious_vendor_alerts() -> None:
    phone_mac = "da:a1:19:11:22:33"

    first = analyze_scan({}, [_obs("192.168.1.40", phone_mac)], scan_time=T0)
    assert first.diff.updated_devices[phone_mac].mac_randomized is True
    assert first.diff.updated_devices[phone_mac].vendor is None
    assert [e.event_type for e in first.events] == [EventType.NEW_DEVICE]


# Verify naive datetimes passed directly to detector functions raise ValueError.
def test_detectors_reject_naive_timestamp() -> None:
    diff_result = diff_snapshot({}, [], scan_time=T0)
    with pytest.raises(ValueError, match="occurred_at must be timezone-aware"):
        detect_arp_spoofing({}, diff_result, occurred_at=datetime(2026, 12, 16, 12, 0))
