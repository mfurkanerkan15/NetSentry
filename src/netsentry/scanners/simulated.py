"""Deterministic YAML scenario-driven scanner for tests, CI, and demos."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Any

import yaml

from netsentry.models import Observation, normalize_mac


class ScenarioError(ValueError):
    """Raised when a simulation scenario YAML file is invalid."""


class ScenarioExhaustedError(RuntimeError):
    """Raised when scan() is called after all ticks in a non-repeating scenario ran."""


@dataclass(frozen=True)
class ScenarioDevice:
    """Single device entry defined inside a scenario tick."""

    ip: IPv4Address
    mac: str
    hostname: str | None = None
    open_ports: frozenset[int] = frozenset()


@dataclass(frozen=True)
class ScenarioTick:
    """A single point-in-time snapshot of visible devices."""

    offset_seconds: float
    devices: tuple[ScenarioDevice, ...]


@dataclass(frozen=True)
class Scenario:
    """Parsed simulation scenario containing a timeline of ticks."""

    name: str
    description: str
    ticks: tuple[ScenarioTick, ...]
    gateway_ip: IPv4Address | None = None


# Parse and validate a single device dictionary from a YAML tick.
def _parse_device(raw: Any, tick_index: int, device_index: int) -> ScenarioDevice:
    if not isinstance(raw, dict):
        raise ScenarioError(f"Tick {tick_index} device {device_index} must be a mapping")
    if "ip" not in raw or "mac" not in raw:
        raise ScenarioError(f"Tick {tick_index} device {device_index} requires 'ip' and 'mac'")

    try:
        ip = IPv4Address(str(raw["ip"]))
        mac = normalize_mac(str(raw["mac"]))
    except ValueError as exc:
        raise ScenarioError(f"Tick {tick_index} device {device_index}: {exc}") from exc

    hostname_raw = raw.get("hostname")
    hostname = str(hostname_raw).strip() if hostname_raw is not None else None
    if hostname == "":
        hostname = None

    ports_raw = raw.get("ports", [])
    if not isinstance(ports_raw, list):
        raise ScenarioError(f"Tick {tick_index} device {device_index} 'ports' must be a list")

    ports: set[int] = set()
    for port in ports_raw:
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise ScenarioError(f"Tick {tick_index} device {device_index} invalid port: {port!r}")
        ports.add(port)

    return ScenarioDevice(
        ip=ip,
        mac=mac,
        hostname=hostname,
        open_ports=frozenset(ports),
    )


# Parse and validate a single tick dictionary from a YAML scenario.
def _parse_tick(raw: Any, tick_index: int) -> ScenarioTick:
    if not isinstance(raw, dict):
        raise ScenarioError(f"Tick {tick_index} must be a mapping")

    offset_raw = raw.get("offset_seconds", tick_index * 60)
    if isinstance(offset_raw, bool) or not isinstance(offset_raw, int | float):
        raise ScenarioError(f"Tick {tick_index} 'offset_seconds' must be a number")

    devices_raw = raw.get("devices", [])
    if not isinstance(devices_raw, list):
        raise ScenarioError(f"Tick {tick_index} 'devices' must be a list")

    devices = tuple(
        _parse_device(device_raw, tick_index=tick_index, device_index=idx)
        for idx, device_raw in enumerate(devices_raw)
    )
    return ScenarioTick(offset_seconds=float(offset_raw), devices=devices)


# Load and validate a YAML scenario file using safe_load.
def load_scenario(path: Path) -> Scenario:
    """Read a YAML scenario file into a validated Scenario object."""
    if not path.is_file():
        raise ScenarioError(f"Scenario file not found: {path}")

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ScenarioError(f"Invalid YAML in {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ScenarioError(f"Scenario root in {path} must be a mapping")

    ticks_raw = data.get("ticks")
    if not isinstance(ticks_raw, list) or not ticks_raw:
        raise ScenarioError(f"Scenario {path} must define a non-empty 'ticks' list")

    gateway_raw = data.get("gateway_ip")
    gateway_ip: IPv4Address | None = None
    if gateway_raw is not None:
        try:
            gateway_ip = IPv4Address(str(gateway_raw))
        except ValueError as exc:
            raise ScenarioError(f"Invalid gateway_ip in {path}: {gateway_raw!r}") from exc

    ticks = tuple(_parse_tick(tick_raw, tick_index=idx) for idx, tick_raw in enumerate(ticks_raw))
    name = str(data.get("name", path.stem)).strip() or path.stem
    description = str(data.get("description", "")).strip()

    return Scenario(
        name=name,
        description=description,
        ticks=ticks,
        gateway_ip=gateway_ip,
    )


class SimulatedScanner:
    """Scanner implementation that replays deterministic ticks from a Scenario."""

    # Initialize the scanner from a Scenario or YAML path with an optional base timestamp.
    def __init__(
        self,
        scenario: Scenario | Path,
        start_time: datetime | None = None,
        repeat_last: bool = False,
    ) -> None:
        self._scenario = load_scenario(scenario) if isinstance(scenario, Path) else scenario
        if start_time is None:
            self._start_time = datetime.now(UTC)
        else:
            if start_time.tzinfo is None or start_time.utcoffset() is None:
                raise ValueError("start_time must be timezone-aware")
            self._start_time = start_time.astimezone(UTC)
        self._repeat_last = repeat_last
        self._index = 0

    # Return the loaded scenario metadata and ticks.
    @property
    def scenario(self) -> Scenario:
        return self._scenario

    # Return the total number of ticks in the loaded scenario.
    @property
    def tick_count(self) -> int:
        return len(self._scenario.ticks)

    # Return how many ticks have not yet been consumed.
    @property
    def remaining_ticks(self) -> int:
        return max(0, len(self._scenario.ticks) - self._index)

    # Advance one tick and return observations filtered by the target IPv4 subnet.
    def scan(self, target: IPv4Network) -> list[Observation]:
        """Return observations from the next scenario tick matching the target subnet."""
        if self._index >= len(self._scenario.ticks):
            if not self._repeat_last:
                raise ScenarioExhaustedError(
                    f"Scenario {self._scenario.name!r} has no remaining ticks"
                )
            tick = self._scenario.ticks[-1]
        else:
            tick = self._scenario.ticks[self._index]
            self._index += 1

        seen_at = self._start_time + timedelta(seconds=tick.offset_seconds)
        return [
            Observation(
                ip=device.ip,
                mac=device.mac,
                seen_at=seen_at,
                hostname=device.hostname,
                open_ports=device.open_ports,
            )
            for device in tick.devices
            if device.ip in target
        ]

    # Reset playback to the first tick of the scenario.
    def reset(self) -> None:
        """Reset the tick cursor back to the beginning of the scenario."""
        self._index = 0
