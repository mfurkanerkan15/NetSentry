from __future__ import annotations

from datetime import UTC, datetime
from ipaddress import IPv4Address

import pytest

from netsentry.enrich import (
    EnrichedObservation,
    enrich_observation,
    enrich_observations,
    is_randomized_mac,
    lookup_vendor,
)
from netsentry.models import Observation


# Verify locally administered MAC addresses (0x02 bit set) are detected as randomized.
@pytest.mark.parametrize(
    "mac",
    [
        "02:00:00:00:00:01",
        "06:11:22:33:44:55",
        "0a:aa:bb:cc:dd:ee",
        "0e:12:34:56:78:9a",
        "DA-A1-19-00-00-01",
    ],
)
def test_is_randomized_mac_true(mac: str) -> None:
    assert is_randomized_mac(mac) is True


# Verify universally administered MAC addresses (0x02 bit clear) return False.
@pytest.mark.parametrize(
    "mac",
    [
        "00:11:22:33:44:55",
        "b8:27:eb:12:34:56",
        "DC-A6-32-11-22-33",
        "f4:f5:d8:00:00:01",
    ],
)
def test_is_randomized_mac_false(mac: str) -> None:
    assert is_randomized_mac(mac) is False


# Verify invalid MAC strings propagate ValueError during randomized-MAC checks.
def test_is_randomized_mac_rejects_invalid_mac() -> None:
    with pytest.raises(ValueError, match="Invalid MAC address"):
        is_randomized_mac("invalid-mac")


# Verify built-in OUI lookup resolves known prefixes and returns None for unknown ones.
def test_lookup_vendor_known_and_unknown() -> None:
    assert lookup_vendor("B8-27-EB-11-22-33") == "Raspberry Pi Foundation"
    assert lookup_vendor("00:11:22:33:44:55") is None


# Verify randomized MACs skip vendor lookup even when the prefix exists in oui_map.
def test_lookup_vendor_skips_randomized_macs() -> None:
    custom_map = {"02:11:22": "Should Not Be Used"}
    assert lookup_vendor("02:11:22:33:44:55", oui_map=custom_map) is None


# Verify custom OUI mappings override the default table for non-randomized MACs.
def test_lookup_vendor_uses_custom_oui_map() -> None:
    custom_map = {"00:de:ad": "TestCorp"}
    assert lookup_vendor("00:de:ad:be:ef:01", oui_map=custom_map) == "TestCorp"


# Verify enrich_observation sets mac_randomized and vendor properly.
def test_enrich_observation_normal_and_randomized() -> None:
    now = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
    pi_obs = Observation(
        ip=IPv4Address("192.168.1.50"),
        mac="b8:27:eb:01:02:03",
        seen_at=now,
        hostname="pihole.local",
    )
    phone_obs = Observation(
        ip=IPv4Address("192.168.1.51"),
        mac="da:a1:19:01:02:03",
        seen_at=now,
    )

    enriched_pi = enrich_observation(pi_obs)
    enriched_phone = enrich_observation(phone_obs)

    assert enriched_pi == EnrichedObservation(
        observation=pi_obs,
        mac_randomized=False,
        vendor="Raspberry Pi Foundation",
    )
    assert enriched_phone == EnrichedObservation(
        observation=phone_obs,
        mac_randomized=True,
        vendor=None,
    )


# Verify enrich_observations enriches a sequence in order including empty input.
def test_enrich_observations_batch() -> None:
    now = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
    obs_list = [
        Observation(ip=IPv4Address("192.168.1.10"), mac="24:0a:c4:00:00:01", seen_at=now),
        Observation(ip=IPv4Address("192.168.1.11"), mac="02:00:00:00:00:02", seen_at=now),
    ]

    assert enrich_observations([]) == []
    results = enrich_observations(obs_list)
    assert [item.vendor for item in results] == ["Espressif", None]
    assert [item.mac_randomized for item in results] == [False, True]
