# NetSentry

[![CI](https://github.com/mfurkanerkan15/NetSentry/actions/workflows/ci.yml/badge.svg)](https://github.com/mfurkanerkan15/NetSentry/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

**Device inventory and security monitor for local networks.**

NetSentry scans the local network, records the devices it sees, and raises an alert when something relevant changes: an unknown device joins, the gateway's MAC address changes (possible ARP spoofing), or a device opens a risky port. Everything runs on your own machine; no data is sent to the cloud.

It includes a scenario-based **simulator**, so development, tests and demos work without a real network, and a **live ARP scanner** for real use.

> **Legal notice:** Only scan networks you own or have explicit written permission to test. NetSentry refuses to scan public IP ranges by default.

---

## Preview

<!-- TODO: add after the dashboard exists. Blur or fake MAC/IP addresses of real devices. -->
<p align="center">
  <img src="docs/dashboard.png" width="90%" alt="NetSentry dashboard">
</p>
<p align="center">
  <img src="docs/demo.gif" width="90%" alt="Demo: unknown device joins, alert fires">
</p>

---

## Why this tool?

Router admin pages show a flat list of connected devices and do not track changes. Larger network monitoring and intrusion detection tools need servers, agents or a long setup. NetSentry sits between the two: it runs with one command, keeps its data in a local SQLite file, and alerts on a small set of relevant events.

---

## Features

- **Device discovery:** ARP sweep (Scapy) with optional TCP port probing of a small, configurable port list.
- **Persistent inventory:** SQLite history of devices, scans, sightings and alerts. Label devices as *known*.
- **Change detection (pure functions, unit tested):**
  | Event | Meaning | Default severity |
  |---|---|---|
  | `NEW_DEVICE` | Unseen MAC joined the network | WARNING |
  | `UNKNOWN_DEVICE` | Device not labelled as known | WARNING |
  | `DEVICE_OFFLINE` | Missed N consecutive scans (default 3) | INFO |
  | `IP_CHANGED` | Same MAC, new IP | INFO |
  | `MAC_CHANGED_FOR_IP` | Same IP now claimed by a different MAC | CRITICAL |
  | `GATEWAY_MAC_CHANGED` | Gateway MAC differs from baseline (possible ARP spoofing) | CRITICAL |
  | `RISKY_PORT_OPENED` | e.g. Telnet (23) or RDP (3389) newly open | WARNING |
- **Randomized MAC handling:** Locally administered (randomized) MAC addresses, as used by modern phones, are detected and flagged. No vendor lookup is attempted for them.
- **Notifications:** Console, Telegram bot, Discord webhook. Duplicate alerts are suppressed with a cooldown.
- **Web dashboard:** FastAPI + Jinja2 + HTMX. Device table, per-device timeline, alert feed, one-click labelling.
- **Safety guard:** Refuses non-private target ranges, limits scan frequency, does not log secrets.
- **Simulator:** YAML scenarios (`new_device.yaml`, `arp_spoof.yaml`, ...) replay network changes in a repeatable way.

---

## Architecture

```mermaid
flowchart LR
    S1[ArpScanner<br/>Scapy, live] --> E
    S2[SimulatedScanner<br/>YAML scenarios] --> E
    E[Enrichment<br/>OUI vendor, MAC type, hostname] --> D[Diff Engine<br/>pure functions]
    D --> R[Detectors<br/>rogue, spoofing, risky ports]
    R --> DB[(SQLite)]
    R --> N[Notifiers<br/>Console / Telegram / Discord]
    DB --> W[FastAPI + HTMX Dashboard]
    DB --> C[Typer CLI]
```

Design principle: the CLI and dashboard are presentation layers only. Scanning, diffing and detection are independent of both and testable without a network.

---

## Quick start (simulation mode, no network needed)

```bash
git clone https://github.com/mfurkanerkan15/NetSentry.git
cd NetSentry
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"

# Replay a scenario and see the alerts
netsentry simulate scenarios/arp_spoof.yaml

# Start the dashboard against the simulator
netsentry serve --simulate scenarios/new_device.yaml
```

---

## Live scanning

Live mode needs raw-socket access, so it needs elevated privileges.

**Windows**
1. Install [Npcap](https://npcap.com/) and tick *"WinPcap API-compatible mode"*.
2. Run the terminal **as Administrator**.
3. Run NetSentry directly on the host (not inside Docker Desktop, which cannot see your LAN).

**Linux**
```bash
sudo netsentry scan --target 192.168.1.0/24
# or grant the capability once instead of using sudo:
sudo setcap cap_net_raw+ep $(readlink -f $(which python3))
```

**Continuous monitoring**
```bash
netsentry watch --target 192.168.1.0/24 --interval 60
```

> Tested on: <!-- TODO: fill in honestly, e.g. "Windows 11 + Npcap, Ubuntu 24.04". Do not claim anything you did not test. -->

---

## CLI reference

| Command | Description |
|---|---|
| `netsentry scan --target CIDR` | One scan, print results |
| `netsentry watch --target CIDR --interval 60` | Continuous scan with alerts |
| `netsentry devices` | List inventory |
| `netsentry label <MAC> --name "Living room TV" --known` | Label a device |
| `netsentry alerts --since 24h` | Show recent alerts |
| `netsentry simulate <scenario.yaml>` | Replay a simulator scenario |
| `netsentry serve [--simulate <scenario>]` | Start the dashboard |

---

## Configuration

`netsentry.yaml` (secrets are read from environment variables, never from the file):

```yaml
scan:
  target: 192.168.1.0/24
  interval_seconds: 60
  offline_after_missed_scans: 3
  risky_ports: [21, 23, 445, 3389]
alerts:
  cooldown_minutes: 30
  telegram:
    enabled: false      # token: NETSENTRY_TELEGRAM_TOKEN, chat id: NETSENTRY_TELEGRAM_CHAT_ID
  discord:
    enabled: false      # webhook: NETSENTRY_DISCORD_WEBHOOK
privacy:
  mask_macs_in_logs: true
```

---

## Development

```bash
ruff check . && ruff format --check .
mypy src
pytest -v --cov=netsentry
```

Tests that need a real network are marked `@pytest.mark.live` and are skipped in CI. The CI pipeline runs lint, type checks and the simulator-based test suite.

<!-- TODO: add the real coverage percentage and test count only after measuring them. -->

---

## Known limitations

- ARP scanning only sees the **local subnet**. Other VLANs and guest networks are invisible.
- Devices in sleep mode may not answer ARP; NetSentry requires several missed scans before marking a device offline.
- Wi-Fi client isolation on some routers hides devices from each other.
- Randomized MACs change per network (and sometimes over time), so phones can appear as new devices.
- ARP spoofing detection is heuristic (MAC/IP consistency checks), not a replacement for a full IDS.
- Docker Desktop (Windows/macOS) cannot perform live ARP scans; use the host or a Linux machine.

---

## Roadmap

- [ ] SNMP / DHCP lease import from the router for more accurate inventory
- [ ] mDNS / SSDP hostname discovery
- [ ] Export to JSON/CSV
- [ ] Optional nmap integration for service fingerprinting

---

## License

[MIT](LICENSE)
