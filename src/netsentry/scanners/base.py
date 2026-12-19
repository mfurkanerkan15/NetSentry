"""Scanner protocol shared by live and simulated network scanners."""

from __future__ import annotations

from ipaddress import IPv4Network
from typing import Protocol

from netsentry.models import Observation


class Scanner(Protocol):
    """Common interface for live ARP and scenario-based simulated scanners."""

    # Scan the given IPv4 subnet and return observed devices.
    def scan(self, target: IPv4Network) -> list[Observation]:
        """Scan target network and return a list of device observations."""
        ...
