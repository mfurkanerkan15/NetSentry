"""MAC address classification and offline OUI vendor enrichment."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from netsentry.models import Observation, normalize_mac

# Small built-in OUI table (lowercase aa:bb:cc prefixes) for offline, zero-dependency lookups.
DEFAULT_OUI_PREFIXES: dict[str, str] = {
    "00:0c:29": "VMware",
    "00:15:5d": "Microsoft Hyper-V",
    "00:1a:11": "Google",
    "00:1b:63": "Apple",
    "00:50:56": "VMware",
    "04:d9:f5": "ASUSTek",
    "08:00:27": "Oracle VirtualBox",
    "24:0a:c4": "Espressif",
    "2c:fd:a1": "ASUSTek",
    "3c:22:fb": "Apple",
    "3c:71:bf": "Espressif",
    "50:c7:bf": "TP-Link",
    "74:ac:b9": "Ubiquiti",
    "8c:85:90": "Apple",
    "a4:50:46": "Xiaomi",
    "ac:bc:32": "Apple",
    "b0:4e:26": "TP-Link",
    "b8:27:eb": "Raspberry Pi Foundation",
    "d8:bb:c1": "Micro-Star INTL",
    "dc:a6:32": "Raspberry Pi Trading",
    "e4:5f:01": "Raspberry Pi Trading",
    "f0:18:98": "Apple",
    "f4:f5:d8": "Google",
}


# Check whether the locally administered bit (0x02) of the first octet is set.
def is_randomized_mac(mac: str) -> bool:
    """Return True if the MAC address has its locally administered bit set."""
    normalized = normalize_mac(mac)
    first_octet = int(normalized[:2], 16)
    return (first_octet & 0x02) != 0


# Look up the hardware vendor from the OUI prefix, skipping randomized MACs.
def lookup_vendor(mac: str, oui_map: Mapping[str, str] | None = None) -> str | None:
    """Return the vendor name for a MAC address, or None if randomized or unknown."""
    normalized = normalize_mac(mac)
    if is_randomized_mac(normalized):
        return None
    table = DEFAULT_OUI_PREFIXES if oui_map is None else oui_map
    return table.get(normalized[:8])


@dataclass(frozen=True)
class EnrichedObservation:
    """An observation paired with MAC classification and vendor metadata."""

    observation: Observation
    mac_randomized: bool
    vendor: str | None = None


# Enrich a single observation with randomized-MAC status and OUI vendor info.
def enrich_observation(
    observation: Observation,
    oui_map: Mapping[str, str] | None = None,
) -> EnrichedObservation:
    """Attach MAC randomization flag and offline vendor lookup to an observation."""
    randomized = is_randomized_mac(observation.mac)
    vendor = None if randomized else lookup_vendor(observation.mac, oui_map=oui_map)
    return EnrichedObservation(
        observation=observation,
        mac_randomized=randomized,
        vendor=vendor,
    )


# Enrich a sequence of observations while preserving their order.
def enrich_observations(
    observations: Iterable[Observation],
    oui_map: Mapping[str, str] | None = None,
) -> list[EnrichedObservation]:
    """Enrich an iterable of observations into a list of EnrichedObservation objects."""
    return [enrich_observation(obs, oui_map=oui_map) for obs in observations]
