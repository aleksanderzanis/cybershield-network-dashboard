# CyberShield Local Network Dashboard

A beginner-friendly, local-only dashboard for discovering devices visible to your Mac on its current private IPv4 subnet.

## Features

- Local Mac IP, default gateway and detected subnet summary
- Device inventory using one ping per address plus the macOS ARP cache
- Best-effort hostname and MAC manufacturer hints
- Search and CSV export of discovered devices
- Inspect one selected device for a small list of common TCP ports
- Dashboard is bound to `127.0.0.1` only; it is not exposed to the LAN or internet

## Important limitations

This is an educational discovery tool, not a complete Wi-Fi client inventory or security audit. A device can be connected but absent if it is sleeping, blocks ping, is isolated by the access point, or has not appeared in the Mac's ARP cache. The router's connected-client list is the authoritative source for Wi-Fi clients. Manufacturer lookups do not reliably identify an exact phone model; private/randomized MAC addresses often hide the vendor.

Only scan a network you own or are authorized to assess. The scanner limits discovery to the detected private IPv4 subnet and at most 256 addresses. Device inspection checks only selected common TCP ports.

## Run on macOS

From this project folder, create and activate a virtual environment if you do not already have one:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open this address on the same Mac:

```text
http://127.0.0.1:5000
```

Press **Scan network**. Keep the terminal running while using the dashboard. Press `Ctrl+C` in Terminal to stop the server.

## Notes

- The project uses Flask for the local web interface.
- It is designed for macOS because it uses `route`, `ifconfig`, `arp` and `ping` commands.
- If you already have a virtual environment in the parent folder, activate it and install `requirements.txt` into that environment instead of creating another one.
