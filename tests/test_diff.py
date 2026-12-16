from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address

import pytest

from netsentry.diff import IpChange, PortOpening, diff_snapshot
from netsentry.enrich import EnrichedObservation, enrich_observation
from netsentry.models import DeviceState, EventType, Observation, Severity

T0 = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)


# Build an EnrichedObservation helper for concise test setup.
def _obs(
    ip: str,
    mac: str,
    seen_at: datetime = T0,
    hostname: str | None = None,
    ports: frozenset[int] = frozenset(),
) -> EnrichedObservation:
    return enrich_observation(
        Observation(
            ip=IPv4Address(ip),
            mac=mac,
            seen_at=seen_at,
            hostname=hostname,
            open_ports=ports,
        )
    )


# Verify an unseen MAC creates DeviceState and emits a NEW_DEVICE WARNING event.
def test_diff_detects_new_device() -> None:
    result = diff_snapshot({}, [_obs("192.168.1.10", "b8:27:eb:00:00:01")], scan_time=T0)

    assert result.new_macs == frozenset({"b8:27:eb:00:00:01"})
    assert len(result.events) == 1
    event = result.events[0]
    assert event.event_type == EventType.NEW_DEVICE
    assert event.severity == Severity.WARNING
    assert event.mac == "b8:27:eb:00:00:01"

    state = result.updated_devices["b8:27:eb:00:00:01"]
    assert state.vendor == "Raspberry Pi Foundation"
    assert state.online is True
    assert state.known is False
    assert state.missed_scans == 0


# Verify an empty scan increments missed_scans without prematurely marking offline.
def test_diff_empty_scan_increments_missed_scans() -> None:
    prev = {
        "b8:27:eb:00:00:01": DeviceState(
            mac="b8:27:eb:00:00:01",
            ip=IPv4Address("192.168.1.10"),
            first_seen=T0,
            last_seen=T0,
            online=True,
            missed_scans=0,
        )
    }

    result = diff_snapshot(prev, [], scan_time=T0 + timedelta(minutes=1))

    assert result.events == ()
    assert result.offline_macs == frozenset()
    state = result.updated_devices["b8:27:eb:00:00:01"]
    assert state.online is True
    assert state.missed_scans == 1


# Verify a flapping device missing 2 scans and returning resets missed_scans with no offline alert.
def test_diff_flapping_device_resets_missed_scans() -> None:
    mac = "b8:27:eb:00:00:01"
    devices: dict[str, DeviceState] = {
        mac: DeviceState(
            mac=mac,
            ip=IPv4Address("192.168.1.10"),
            first_seen=T0,
            last_seen=T0,
            known=True,
        )
    }

    r1 = diff_snapshot(
        devices, [], scan_time=T0 + timedelta(minutes=1), offline_after_missed_scans=3
    )
    r2 = diff_snapshot(
        r1.updated_devices, [], scan_time=T0 + timedelta(minutes=2), offline_after_missed_scans=3
    )
    assert r1.events == ()
    assert r2.events == ()
    assert r2.updated_devices[mac].missed_scans == 2
    assert r2.updated_devices[mac].online is True

    r3 = diff_snapshot(
        r2.updated_devices,
        [_obs("192.168.1.10", mac, seen_at=T0 + timedelta(minutes=3))],
        scan_time=T0 + timedelta(minutes=3),
        offline_after_missed_scans=3,
    )
    assert r3.events == ()
    assert r3.updated_devices[mac].missed_scans == 0
    assert r3.updated_devices[mac].online is True


# Verify DEVICE_OFFLINE fires once after N consecutive missed scans and does not repeat on N+1.
def test_diff_marks_offline_after_threshold_and_does_not_repeat() -> None:
    mac = "b8:27:eb:00:00:01"
    devices: dict[str, DeviceState] = {
        mac: DeviceState(
            mac=mac,
            ip=IPv4Address("192.168.1.10"),
            first_seen=T0,
            last_seen=T0,
            known=True,
        )
    }

    r1 = diff_snapshot(devices, [], scan_time=T0 + timedelta(minutes=1))
    r2 = diff_snapshot(r1.updated_devices, [], scan_time=T0 + timedelta(minutes=2))
    r3 = diff_snapshot(r2.updated_devices, [], scan_time=T0 + timedelta(minutes=3))
    r4 = diff_snapshot(r3.updated_devices, [], scan_time=T0 + timedelta(minutes=4))

    assert r1.events == ()
    assert r2.events == ()
    assert len(r3.events) == 1
    assert r3.events[0].event_type == EventType.DEVICE_OFFLINE
    assert r3.events[0].severity == Severity.INFO
    assert r3.offline_macs == frozenset({mac})
    assert r3.updated_devices[mac].online is False
    assert r4.events == ()
    assert r4.updated_devices[mac].missed_scans == 4


# Verify IP_CHANGED fires with INFO severity when the same MAC moves to a new IP.
def test_diff_detects_ip_change() -> None:
    mac = "b8:27:eb:00:00:01"
    prev = {
        mac: DeviceState(
            mac=mac,
            ip=IPv4Address("192.168.1.10"),
            first_seen=T0,
            last_seen=T0,
            known=True,
        )
    }

    result = diff_snapshot(
        prev,
        [_obs("192.168.1.55", mac, seen_at=T0 + timedelta(minutes=1))],
        scan_time=T0 + timedelta(minutes=1),
    )

    assert result.ip_changes == (
        IpChange(mac=mac, old_ip=IPv4Address("192.168.1.10"), new_ip=IPv4Address("192.168.1.55")),
    )
    assert len(result.events) == 1
    assert result.events[0].event_type == EventType.IP_CHANGED
    assert result.events[0].severity == Severity.INFO


# Verify duplicate observations for the same MAC in one scan merge ports and track IP map.
def test_diff_merges_duplicate_mac_observations() -> None:
    mac = "b8:27:eb:00:00:01"
    obs1 = _obs("192.168.1.10", mac, seen_at=T0, ports=frozenset({80}))
    obs2 = _obs(
        "192.168.1.10",
        mac,
        seen_at=T0 + timedelta(seconds=5),
        hostname="pi.local",
        ports=frozenset({23}),
    )

    result = diff_snapshot({}, [obs1, obs2], scan_time=T0 + timedelta(seconds=5))

    state = result.updated_devices[mac]
    assert state.open_ports == frozenset({23, 80})
    assert state.hostname == "pi.local"
    assert result.port_openings == (
        PortOpening(mac=mac, ip=IPv4Address("192.168.1.10"), ports=frozenset({23, 80})),
    )


# Verify invalid threshold and naive scan_time raise ValueError.
def test_diff_validates_inputs() -> None:
    with pytest.raises(ValueError, match="offline_after_missed_scans must be >= 1"):
        diff_snapshot({}, [], scan_time=T0, offline_after_missed_scans=0)

    with pytest.raises(ValueError, match="scan_time must be timezone-aware"):
        diff_snapshot({}, [], scan_time=datetime(2026, 12, 16, 12, 0))
