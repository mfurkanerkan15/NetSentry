from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path

from netsentry.models import DeviceState, EventType, Observation, SecurityEvent, Severity
from netsentry.store import SqliteStore

T0 = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)


# Verify devices can be saved, fetched, updated, and labelled with known status.
def test_store_devices_and_labelling(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "netsentry.db"
    device = DeviceState(
        mac="b8:27:eb:00:00:10",
        ip=IPv4Address("192.168.1.10"),
        first_seen=T0,
        last_seen=T0,
        hostname="nas.local",
        vendor="Raspberry Pi Foundation",
        open_ports=frozenset({22, 443}),
    )

    with SqliteStore(db_path) as store:
        store.save_devices([device])
        loaded = store.get_device("B8-27-EB-00-00-10")
        assert loaded == device

        assert store.label_device("b8:27:eb:00:00:10", "Home NAS", known=True) is True
        assert store.label_device("00:11:22:33:44:55", "Missing", known=True) is False

        labelled = store.get_device("b8:27:eb:00:00:10")
        assert labelled is not None
        assert labelled.label == "Home NAS"
        assert labelled.known is True
        assert len(store.get_all_devices()) == 1


# Verify scans and device sightings are persisted and ordered newest first.
def test_store_record_scan_and_sightings() -> None:
    obs1 = Observation(
        ip=IPv4Address("192.168.1.10"),
        mac="b8:27:eb:00:00:10",
        seen_at=T0,
        hostname="nas.local",
        open_ports=frozenset({22}),
    )
    obs2 = Observation(
        ip=IPv4Address("192.168.1.10"),
        mac="b8:27:eb:00:00:10",
        seen_at=T0 + timedelta(minutes=1),
        hostname="nas.local",
        open_ports=frozenset({22, 443}),
    )

    with SqliteStore(":memory:") as store:
        scan1 = store.record_scan(T0, "192.168.1.0/24", [obs1], mode="simulate")
        scan2 = store.record_scan(
            T0 + timedelta(minutes=1), "192.168.1.0/24", [obs2], mode="simulate"
        )
        assert scan2 > scan1

        sightings = store.get_device_sightings("b8:27:eb:00:00:10")
        assert len(sightings) == 2
        assert sightings[0].seen_at == T0 + timedelta(minutes=1)
        assert sightings[0].open_ports == frozenset({22, 443})
        assert sightings[1].open_ports == frozenset({22})


# Verify alerts are stored, filtered by since, and support dedupe last-notified lookups.
def test_store_alerts_and_last_notified() -> None:
    ev1 = SecurityEvent(
        event_type=EventType.NEW_DEVICE,
        severity=Severity.WARNING,
        subject="24:0a:c4:00:00:55",
        message="New device joined",
        occurred_at=T0,
        mac="24:0a:c4:00:00:55",
        ip=IPv4Address("192.168.1.55"),
        details=(("ip", "192.168.1.55"),),
    )
    ev2 = SecurityEvent(
        event_type=EventType.UNKNOWN_DEVICE,
        severity=Severity.WARNING,
        subject="24:0a:c4:00:00:55",
        message="Suppressed duplicate",
        occurred_at=T0 + timedelta(minutes=5),
        mac="24:0a:c4:00:00:55",
        ip=IPv4Address("192.168.1.55"),
    )

    with SqliteStore(":memory:") as store:
        store.record_alerts([(ev1, True), (ev2, False)])

        all_alerts = store.list_alerts()
        assert len(all_alerts) == 2
        assert all_alerts[0].event_type == EventType.UNKNOWN_DEVICE
        assert all_alerts[0].notified is False
        assert all_alerts[1].details == (("ip", "192.168.1.55"),)

        recent = store.list_alerts(since=T0 + timedelta(minutes=2))
        assert len(recent) == 1
        assert recent[0].event_type == EventType.UNKNOWN_DEVICE

        assert store.get_last_notified_at(EventType.NEW_DEVICE, "24:0a:c4:00:00:55") == T0
        assert store.get_last_notified_at(EventType.UNKNOWN_DEVICE, "24:0a:c4:00:00:55") is None


# Verify metadata get/set operations persist and overwrite cleanly.
def test_store_metadata_roundtrip() -> None:
    with SqliteStore(":memory:") as store:
        assert store.get_metadata("gateway_mac") is None
        store.set_metadata("gateway_mac", "50:c7:bf:00:00:01")
        assert store.get_metadata("gateway_mac") == "50:c7:bf:00:00:01"
        store.set_metadata("gateway_mac", "50:c7:bf:00:00:02")
        assert store.get_metadata("gateway_mac") == "50:c7:bf:00:00:02"
