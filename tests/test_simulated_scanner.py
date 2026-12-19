from __future__ import annotations

from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import pytest

from netsentry.detectors import analyze_scan
from netsentry.enrich import enrich_observations
from netsentry.models import DeviceState, EventType, Severity
from netsentry.scanners import (
    Scenario,
    ScenarioDevice,
    ScenarioError,
    ScenarioExhaustedError,
    ScenarioTick,
    SimulatedScanner,
    load_scenario,
)

SCENARIOS_DIR = Path(__file__).resolve().parent.parent / "scenarios"
SUBNET = IPv4Network("192.168.1.0/24")
T0 = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)


# Run all ticks of a scenario through enrich_observations and analyze_scan.
def _replay_scenario(
    filename: str,
    known_macs: set[str] | None = None,
) -> list[list[EventType]]:
    scanner = SimulatedScanner(SCENARIOS_DIR / filename, start_time=T0)
    devices: dict[str, DeviceState] = {}
    gateway_mac: str | None = None
    events_per_tick: list[list[EventType]] = []

    for _ in range(scanner.tick_count):
        raw_obs = scanner.scan(SUBNET)
        enriched = enrich_observations(raw_obs)
        scan_time = raw_obs[0].seen_at if raw_obs else T0
        analysis = analyze_scan(
            previous_devices=devices,
            observations=enriched,
            scan_time=scan_time,
            gateway_ip=scanner.scenario.gateway_ip,
            baseline_gateway_mac=gateway_mac,
        )
        gateway_mac = analysis.gateway_mac
        devices = {
            mac: (
                DeviceState(
                    mac=state.mac,
                    ip=state.ip,
                    first_seen=state.first_seen,
                    last_seen=state.last_seen,
                    hostname=state.hostname,
                    vendor=state.vendor,
                    mac_randomized=state.mac_randomized,
                    known=True,
                    label=state.label,
                    missed_scans=state.missed_scans,
                    online=state.online,
                    open_ports=state.open_ports,
                )
                if known_macs and mac in known_macs
                else state
            )
            for mac, state in analysis.diff.updated_devices.items()
        }
        events_per_tick.append([event.event_type for event in analysis.events])

    return events_per_tick


# Verify baseline.yaml runs cleanly without alerts once initial devices are marked known.
def test_baseline_scenario_steady_state() -> None:
    known = {"50:c7:bf:00:00:01", "b8:27:eb:00:00:10", "04:d9:f5:00:00:20"}
    events = _replay_scenario("baseline.yaml", known_macs=known)

    assert len(events) == 2
    assert events[0] == [EventType.NEW_DEVICE, EventType.NEW_DEVICE, EventType.NEW_DEVICE]
    assert events[1] == []


# Verify new_device.yaml emits NEW_DEVICE when the Espressif sensor joins on tick 2.
def test_new_device_scenario() -> None:
    known = {"50:c7:bf:00:00:01", "b8:27:eb:00:00:10"}
    events = _replay_scenario("new_device.yaml", known_macs=known)

    assert events[1] == [EventType.NEW_DEVICE]


# Verify device_offline.yaml emits DEVICE_OFFLINE only on the 3rd missed scan.
def test_device_offline_scenario() -> None:
    known = {"50:c7:bf:00:00:01", "b8:27:eb:00:00:10"}
    events = _replay_scenario("device_offline.yaml", known_macs=known)

    assert len(events) == 4
    assert events[1] == []
    assert events[2] == []
    assert events[3] == [EventType.DEVICE_OFFLINE]


# Verify arp_spoof.yaml triggers both MAC_CHANGED_FOR_IP and GATEWAY_MAC_CHANGED as CRITICAL.
def test_arp_spoof_scenario() -> None:
    known = {"50:c7:bf:00:00:01", "b8:27:eb:00:00:10"}
    scanner = SimulatedScanner(SCENARIOS_DIR / "arp_spoof.yaml", start_time=T0)

    first_obs = enrich_observations(scanner.scan(SUBNET))
    first = analyze_scan(
        {},
        first_obs,
        scan_time=first_obs[0].observation.seen_at,
        gateway_ip=scanner.scenario.gateway_ip,
    )
    devices = {
        mac: DeviceState(
            mac=s.mac,
            ip=s.ip,
            first_seen=s.first_seen,
            last_seen=s.last_seen,
            known=mac in known,
        )
        for mac, s in first.diff.updated_devices.items()
    }

    second_obs = enrich_observations(scanner.scan(SUBNET))
    second = analyze_scan(
        devices,
        second_obs,
        scan_time=second_obs[0].observation.seen_at,
        gateway_ip=scanner.scenario.gateway_ip,
        baseline_gateway_mac=first.gateway_mac,
    )

    critical_types = {
        event.event_type for event in second.events if event.severity == Severity.CRITICAL
    }
    assert critical_types == {EventType.MAC_CHANGED_FOR_IP, EventType.GATEWAY_MAC_CHANGED}


# Verify risky_port.yaml emits RISKY_PORT_OPENED when Telnet and RDP open on tick 2.
def test_risky_port_scenario() -> None:
    known = {"50:c7:bf:00:00:01", "04:d9:f5:00:00:20"}
    events = _replay_scenario("risky_port.yaml", known_macs=known)

    assert events[1] == [EventType.RISKY_PORT_OPENED]


# Verify randomized_mac.yaml flags the phone as mac_randomized without vendor lookup.
def test_randomized_mac_scenario() -> None:
    scanner = SimulatedScanner(SCENARIOS_DIR / "randomized_mac.yaml", start_time=T0)
    scanner.scan(SUBNET)
    enriched = enrich_observations(scanner.scan(SUBNET))

    phone = next(item for item in enriched if item.observation.ip == IPv4Address("192.168.1.42"))
    assert phone.mac_randomized is True
    assert phone.vendor is None


# Verify SimulatedScanner filters observations by target subnet and supports repeat_last/reset.
def test_scanner_filters_subnet_and_handles_exhaustion() -> None:
    scenario = Scenario(
        name="custom",
        description="test",
        ticks=(
            ScenarioTick(
                offset_seconds=0,
                devices=(
                    ScenarioDevice(ip=IPv4Address("192.168.1.10"), mac="00:11:22:33:44:55"),
                    ScenarioDevice(ip=IPv4Address("10.0.0.5"), mac="00:11:22:33:44:66"),
                ),
            ),
        ),
    )

    scanner = SimulatedScanner(scenario, start_time=T0, repeat_last=False)
    assert scanner.tick_count == 1
    assert scanner.remaining_ticks == 1

    obs = scanner.scan(SUBNET)
    assert [item.ip for item in obs] == [IPv4Address("192.168.1.10")]
    assert scanner.remaining_ticks == 0

    with pytest.raises(ScenarioExhaustedError):
        scanner.scan(SUBNET)

    scanner.reset()
    assert scanner.remaining_ticks == 1

    repeating = SimulatedScanner(scenario, start_time=T0, repeat_last=True)
    assert len(repeating.scan(SUBNET)) == 1
    assert len(repeating.scan(SUBNET)) == 1


# Verify invalid YAML scenarios and naive start_time raise clear errors.
def test_invalid_scenarios_and_naive_start_time(tmp_path: Path) -> None:
    missing = tmp_path / "missing.yaml"
    with pytest.raises(ScenarioError, match="Scenario file not found"):
        load_scenario(missing)

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("ticks: []\n", encoding="utf-8")
    with pytest.raises(ScenarioError, match="non-empty 'ticks'"):
        load_scenario(bad_yaml)

    bad_port = tmp_path / "bad_port.yaml"
    bad_port.write_text(
        "ticks:\n  - devices:\n      - ip: 192.168.1.1\n        mac: '00:11:22:33:44:55'\n"
        "        ports: [99999]\n",
        encoding="utf-8",
    )
    with pytest.raises(ScenarioError, match="invalid port"):
        load_scenario(bad_port)

    with pytest.raises(ValueError, match="start_time must be timezone-aware"):
        SimulatedScanner(SCENARIOS_DIR / "baseline.yaml", start_time=datetime(2026, 12, 16, 12, 0))
