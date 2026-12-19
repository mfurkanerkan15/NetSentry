"""SQLite persistence repository for devices, scans, sightings, alerts, and metadata."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path
from types import TracebackType

from netsentry.models import (
    DeviceState,
    EventType,
    Observation,
    SecurityEvent,
    Severity,
    normalize_mac,
)


@dataclass(frozen=True)
class AlertRecord:
    """Persisted alert row returned from SQLite."""

    id: int
    event_type: EventType
    severity: Severity
    subject: str
    message: str
    occurred_at: datetime
    mac: str | None
    ip: IPv4Address | None
    details: tuple[tuple[str, str], ...]
    notified: bool


@dataclass(frozen=True)
class SightingRecord:
    """Persisted per-scan device sighting row for device timelines."""

    id: int
    scan_id: int
    mac: str
    ip: IPv4Address
    seen_at: datetime
    hostname: str | None
    open_ports: frozenset[int]


# Format a timezone-aware datetime as a UTC ISO-8601 string for SQLite storage.
def _to_iso_utc(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(UTC).isoformat()


# Parse an ISO-8601 string from SQLite back into a timezone-aware UTC datetime.
def _from_iso_utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


# Serialize a frozenset of ports into a deterministic JSON array string.
def _encode_ports(ports: frozenset[int]) -> str:
    return json.dumps(sorted(ports))


# Deserialize a JSON array string of ports back into a frozenset[int].
def _decode_ports(raw: str) -> frozenset[int]:
    data = json.loads(raw)
    return frozenset(int(port) for port in data)


class SqliteStore:
    """Single SQLite repository using parameterized queries for all persistence."""

    # Open a SQLite connection (creating parent directories for file paths) and ensure schema.
    def __init__(self, db_path: Path | str) -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self.init_schema()

    # Support use as a context manager that closes the database connection on exit.
    def __enter__(self) -> SqliteStore:
        return self

    # Close the SQLite connection when exiting a with-block.
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    # Close the underlying SQLite connection.
    def close(self) -> None:
        """Close the SQLite database connection."""
        self._conn.close()

    # Create all required tables and indexes if they do not exist yet.
    def init_schema(self) -> None:
        """Initialize the SQLite schema idempotently."""
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    mac TEXT PRIMARY KEY,
                    ip TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    hostname TEXT,
                    vendor TEXT,
                    mac_randomized INTEGER NOT NULL DEFAULT 0,
                    known INTEGER NOT NULL DEFAULT 0,
                    label TEXT,
                    missed_scans INTEGER NOT NULL DEFAULT 0,
                    online INTEGER NOT NULL DEFAULT 1,
                    open_ports TEXT NOT NULL DEFAULT '[]'
                );

                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scanned_at TEXT NOT NULL,
                    target TEXT NOT NULL,
                    device_count INTEGER NOT NULL,
                    mode TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sightings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                    mac TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    seen_at TEXT NOT NULL,
                    hostname TEXT,
                    open_ports TEXT NOT NULL DEFAULT '[]'
                );
                CREATE INDEX IF NOT EXISTS idx_sightings_mac_seen
                    ON sightings(mac, seen_at DESC);

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    message TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    mac TEXT,
                    ip TEXT,
                    details TEXT NOT NULL DEFAULT '[]',
                    notified INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_dedupe
                    ON alerts(event_type, subject, notified, occurred_at DESC);

                CREATE TABLE IF NOT EXISTS metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    # Convert a SQLite row from the devices table into a DeviceState model.
    @staticmethod
    def _row_to_device(row: sqlite3.Row) -> DeviceState:
        return DeviceState(
            mac=str(row["mac"]),
            ip=IPv4Address(str(row["ip"])),
            first_seen=_from_iso_utc(str(row["first_seen"])),
            last_seen=_from_iso_utc(str(row["last_seen"])),
            hostname=row["hostname"],
            vendor=row["vendor"],
            mac_randomized=bool(row["mac_randomized"]),
            known=bool(row["known"]),
            label=row["label"],
            missed_scans=int(row["missed_scans"]),
            online=bool(row["online"]),
            open_ports=_decode_ports(str(row["open_ports"])),
        )

    # Load all known and seen devices keyed by normalized MAC address.
    def get_all_devices(self) -> dict[str, DeviceState]:
        """Return all persisted devices keyed by MAC address."""
        rows = self._conn.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
        devices: dict[str, DeviceState] = {}
        for row in rows:
            device = self._row_to_device(row)
            devices[device.mac] = device
        return devices

    # Fetch a single device by MAC address, or None if not found.
    def get_device(self, mac: str) -> DeviceState | None:
        """Return a single persisted device by MAC address, or None."""
        normalized = normalize_mac(mac)
        row = self._conn.execute("SELECT * FROM devices WHERE mac = ?", (normalized,)).fetchone()
        return None if row is None else self._row_to_device(row)

    # Upsert a collection of DeviceState records into the devices table.
    def save_devices(self, devices: Iterable[DeviceState]) -> None:
        """Insert or update device inventory records."""
        rows = [
            (
                d.mac,
                str(d.ip),
                _to_iso_utc(d.first_seen),
                _to_iso_utc(d.last_seen),
                d.hostname,
                d.vendor,
                int(d.mac_randomized),
                int(d.known),
                d.label,
                d.missed_scans,
                int(d.online),
                _encode_ports(d.open_ports),
            )
            for d in devices
        ]
        if not rows:
            return

        with self._conn:
            self._conn.executemany(
                """
                INSERT INTO devices (
                    mac, ip, first_seen, last_seen, hostname, vendor,
                    mac_randomized, known, label, missed_scans, online, open_ports
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    ip = excluded.ip,
                    first_seen = excluded.first_seen,
                    last_seen = excluded.last_seen,
                    hostname = excluded.hostname,
                    vendor = excluded.vendor,
                    mac_randomized = excluded.mac_randomized,
                    known = excluded.known,
                    label = excluded.label,
                    missed_scans = excluded.missed_scans,
                    online = excluded.online,
                    open_ports = excluded.open_ports
                """,
                rows,
            )

    # Update a device's label and known status; return False if the MAC does not exist.
    def label_device(self, mac: str, label: str | None, known: bool = True) -> bool:
        """Assign a human-readable label and known flag to an existing device."""
        normalized = normalize_mac(mac)
        cleaned_label = label.strip() if label is not None else None
        if cleaned_label == "":
            cleaned_label = None

        with self._conn:
            cursor = self._conn.execute(
                "UPDATE devices SET label = ?, known = ? WHERE mac = ?",
                (cleaned_label, int(known), normalized),
            )
        return cursor.rowcount > 0

    # Record a scan summary and its individual device sightings, returning the new scan ID.
    def record_scan(
        self,
        scanned_at: datetime,
        target: str,
        observations: Sequence[Observation],
        mode: str = "simulate",
    ) -> int:
        """Persist a scan run and all associated device sightings."""
        iso_time = _to_iso_utc(scanned_at)
        with self._conn:
            cursor = self._conn.execute(
                "INSERT INTO scans (scanned_at, target, device_count, mode) VALUES (?, ?, ?, ?)",
                (iso_time, target, len(observations), mode),
            )
            scan_id = int(cursor.lastrowid) if cursor.lastrowid is not None else 0
            if observations:
                self._conn.executemany(
                    """
                    INSERT INTO sightings (scan_id, mac, ip, seen_at, hostname, open_ports)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            scan_id,
                            obs.mac,
                            str(obs.ip),
                            _to_iso_utc(obs.seen_at),
                            obs.hostname,
                            _encode_ports(obs.open_ports),
                        )
                        for obs in observations
                    ],
                )
        return scan_id

    # Return recent sightings for a specific MAC address ordered newest first.
    def get_device_sightings(self, mac: str, limit: int = 50) -> list[SightingRecord]:
        """Fetch recent sightings for a device MAC address."""
        normalized = normalize_mac(mac)
        rows = self._conn.execute(
            """
            SELECT id, scan_id, mac, ip, seen_at, hostname, open_ports
            FROM sightings
            WHERE mac = ?
            ORDER BY seen_at DESC, id DESC
            LIMIT ?
            """,
            (normalized, limit),
        ).fetchall()
        return [
            SightingRecord(
                id=int(row["id"]),
                scan_id=int(row["scan_id"]),
                mac=str(row["mac"]),
                ip=IPv4Address(str(row["ip"])),
                seen_at=_from_iso_utc(str(row["seen_at"])),
                hostname=row["hostname"],
                open_ports=_decode_ports(str(row["open_ports"])),
            )
            for row in rows
        ]

    # Persist security events along with whether each event triggered a notification.
    def record_alerts(self, items: Sequence[tuple[SecurityEvent, bool]]) -> None:
        """Persist security events and their notification delivery status."""
        if not items:
            return
        rows = [
            (
                event.event_type.value,
                event.severity.value,
                event.subject,
                event.message,
                _to_iso_utc(event.occurred_at),
                event.mac,
                str(event.ip) if event.ip is not None else None,
                json.dumps([list(pair) for pair in event.details]),
                int(notified),
            )
            for event, notified in items
        ]
        with self._conn:
            self._conn.executemany(
                """
                INSERT INTO alerts (
                    event_type, severity, subject, message, occurred_at,
                    mac, ip, details, notified
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )

    # Query persisted alerts optionally filtered by a lower-bound timestamp.
    def list_alerts(
        self,
        since: datetime | None = None,
        limit: int = 100,
    ) -> list[AlertRecord]:
        """Return persisted alerts ordered newest first, optionally filtered by since."""
        if since is not None:
            rows = self._conn.execute(
                """
                SELECT * FROM alerts
                WHERE occurred_at >= ?
                ORDER BY occurred_at DESC, id DESC
                LIMIT ?
                """,
                (_to_iso_utc(since), limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT * FROM alerts
                ORDER BY occurred_at DESC, id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        results: list[AlertRecord] = []
        for row in rows:
            raw_details = json.loads(str(row["details"]))
            details = tuple((str(pair[0]), str(pair[1])) for pair in raw_details)
            results.append(
                AlertRecord(
                    id=int(row["id"]),
                    event_type=EventType(str(row["event_type"])),
                    severity=Severity(str(row["severity"])),
                    subject=str(row["subject"]),
                    message=str(row["message"]),
                    occurred_at=_from_iso_utc(str(row["occurred_at"])),
                    mac=row["mac"],
                    ip=IPv4Address(str(row["ip"])) if row["ip"] is not None else None,
                    details=details,
                    notified=bool(row["notified"]),
                )
            )
        return results

    # Return the most recent timestamp when (event_type, subject) was notified.
    def get_last_notified_at(self, event_type: EventType, subject: str) -> datetime | None:
        """Look up the last notification timestamp for alert cooldown deduplication."""
        row = self._conn.execute(
            """
            SELECT occurred_at FROM alerts
            WHERE event_type = ? AND subject = ? AND notified = 1
            ORDER BY occurred_at DESC, id DESC
            LIMIT 1
            """,
            (event_type.value, subject),
        ).fetchone()
        return None if row is None else _from_iso_utc(str(row["occurred_at"]))

    # Read a key-value metadata entry such as the baseline gateway MAC.
    def get_metadata(self, key: str) -> str | None:
        """Return a metadata value by key, or None if unset."""
        row = self._conn.execute("SELECT value FROM metadata WHERE key = ?", (key,)).fetchone()
        return None if row is None else str(row["value"])

    # Upsert a key-value metadata entry.
    def set_metadata(self, key: str, value: str) -> None:
        """Insert or update a metadata key-value pair."""
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO metadata (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )
