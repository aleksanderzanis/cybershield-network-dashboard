"""Local-network discovery helpers for CyberShield.

This module only discovers hosts inside the active Mac's private IPv4 subnet.
Discovery uses one ICMP ping per address plus the local ARP cache. It does not
provide a guaranteed inventory of every Wi-Fi client; use the router's client
list for the authoritative list.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from mac_vendor_lookup import MacLookup

    _VENDOR_LOOKUP = MacLookup()
except ImportError:
    _VENDOR_LOOKUP = None

MAX_WORKERS = 32
MAX_SCAN_ADDRESSES = 256
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    5000: "Development server",
    8080: "HTTP alternate",
    8443: "HTTPS alternate",
}
PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def is_private_ipv4(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.version == 4 and any(address in network for network in PRIVATE_NETWORKS)


def get_local_ip() -> str | None:
    """Get the local IPv4 selected by the default route (no data is sent)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 80))
        candidate = sock.getsockname()[0]
        return candidate if is_private_ipv4(candidate) else None
    except OSError:
        return None
    finally:
        sock.close()


def get_gateway() -> str | None:
    if platform.system() != "Darwin":
        return None
    try:
        result = subprocess.run(
            ["route", "-n", "get", "default"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        match = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", result.stdout)
        gateway = match.group(1) if match else None
        return gateway if gateway and is_private_ipv4(gateway) else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def get_network(local_ip: str) -> ipaddress.IPv4Network:
    """Detect the current macOS interface subnet and cap it at /24."""
    prefix = 24
    if platform.system() == "Darwin":
        try:
            route = subprocess.run(
                ["route", "-n", "get", "default"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            interface_match = re.search(r"interface:\s*(\S+)", route.stdout)
            if interface_match:
                result = subprocess.run(
                    ["ifconfig", interface_match.group(1)],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                for line in result.stdout.splitlines():
                    match = re.search(
                        r"inet\s+(\d+\.\d+\.\d+\.\d+).*?netmask\s+(0x[0-9a-fA-F]+)",
                        line,
                    )
                    if match and match.group(1) == local_ip:
                        mask_int = int(match.group(2), 16)
                        mask = str(ipaddress.IPv4Address(mask_int))
                        prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
                        break
        except (OSError, subprocess.TimeoutExpired, ValueError):
            pass

    network = ipaddress.ip_network(f"{local_ip}/{prefix}", strict=False)
    if network.num_addresses > MAX_SCAN_ADDRESSES:
        network = ipaddress.ip_network(f"{local_ip}/24", strict=False)
    return network


def ping_device(ip: str) -> bool:
    if platform.system() != "Darwin":
        return False
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "1000", ip],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def get_arp_table() -> dict[str, dict[str, str]]:
    """Read MAC addresses currently known to this Mac's ARP cache."""
    devices: dict[str, dict[str, str]] = {}
    pattern = re.compile(
        r"^(.*?)\s+\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)",
        re.IGNORECASE,
    )
    try:
        result = subprocess.run(
            ["arp", "-an"], capture_output=True, text=True, timeout=5, check=False
        )
        for line in result.stdout.splitlines():
            match = pattern.search(line.strip())
            if not match:
                continue
            hostname, ip, mac = match.groups()
            if mac.lower() == "incomplete":
                continue
            devices[ip] = {
                "hostname": hostname.strip() if hostname.strip() not in ("", "?") else "Unknown",
                "mac": mac.lower(),
            }
    except (OSError, subprocess.TimeoutExpired):
        pass
    return devices


def get_mac_address(ip: str) -> str:
    try:
        result = subprocess.run(
            ["arp", "-an", ip], capture_output=True, text=True, timeout=3, check=False
        )
        match = re.search(
            r"\bat\s+((?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2})\b",
            result.stdout,
        )
        if match:
            return match.group(1).lower()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "Unavailable"


def resolve_hostname(ip: str) -> str:
    try:
        name = socket.gethostbyaddr(ip)[0]
        return name if name and name != ip else "Unknown"
    except (socket.herror, socket.gaierror, OSError):
        return "Unknown"


def get_manufacturer(mac: str) -> str:
    if not mac or mac == "Unavailable":
        return "Unknown"
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac.lower()):
        return "Unknown"
    first_octet = int(mac.split(":")[0], 16)
    if first_octet & 0x02:
        return "Private / randomized MAC"
    if first_octet & 0x01:
        return "Unknown"
    if _VENDOR_LOOKUP is None:
        return "Vendor library not installed"
    try:
        return str(_VENDOR_LOOKUP.lookup(mac))
    except Exception:
        return "Unknown manufacturer"


def identify_device(hostname: str, manufacturer: str, is_gateway: bool, is_local: bool) -> str:
    if is_local:
        return "This Mac"
    if is_gateway:
        return "Router / gateway"
    info = f"{hostname} {manufacturer}".lower()
    if "iphone" in info:
        return "iPhone (name hint)"
    if "ipad" in info:
        return "iPad (name hint)"
    if "samsung" in info or "galaxy" in info:
        return "Samsung device"
    if "apple" in info:
        return "Apple device"
    if "google" in info or "pixel" in info:
        return "Google device"
    if "xiaomi" in info or "redmi" in info:
        return "Xiaomi device"
    if "huawei" in info:
        return "Huawei device"
    if "tp-link" in info or "tp link" in info:
        return "TP-Link device"
    if "private / randomized" in info:
        return "Unknown (private MAC)"
    return "Unknown device"


def discover_devices(network: ipaddress.IPv4Network, local_ip: str, gateway: str | None) -> list[dict]:
    """Ping each address in the user's own private subnet and merge ARP results."""
    hosts = [str(ip) for ip in network.hosts() if str(ip) != local_ip]
    responding: set[str] = set()

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        jobs = {executor.submit(ping_device, ip): ip for ip in hosts}
        for future in as_completed(jobs):
            ip = jobs[future]
            try:
                if future.result():
                    responding.add(ip)
            except Exception:
                continue

    arp_devices = get_arp_table()
    found: dict[str, dict] = {}

    for ip in responding:
        found[ip] = {
            "ip": ip,
            "hostname": "Unknown",
            "mac": "Unavailable",
            "status": "Ping response",
        }

    for ip, info in arp_devices.items():
        try:
            if ipaddress.ip_address(ip) not in network:
                continue
        except ValueError:
            continue
        found[ip] = {
            "ip": ip,
            "hostname": info["hostname"],
            "mac": info["mac"],
            "status": "Ping response" if ip in responding else "ARP cache entry",
        }

    if gateway:
        try:
            if ipaddress.ip_address(gateway) in network:
                found.setdefault(
                    gateway,
                    {"ip": gateway, "hostname": "Router / gateway", "mac": "Unavailable", "status": "Default gateway"},
                )
        except ValueError:
            gateway = None

    found[local_ip] = {
        "ip": local_ip,
        "hostname": socket.gethostname(),
        "mac": "This Mac",
        "status": "Local computer",
    }

    results = []
    for ip, device in found.items():
        is_local = ip == local_ip
        is_gateway = bool(gateway and ip == gateway)
        if is_local:
            manufacturer = "Apple"
        else:
            mac = device.get("mac", "Unavailable")
            if mac == "Unavailable":
                mac = get_mac_address(ip)
            device["mac"] = mac
            manufacturer = get_manufacturer(mac)

        if device.get("hostname", "Unknown") == "Unknown":
            device["hostname"] = resolve_hostname(ip)

        device["manufacturer"] = manufacturer
        device["device_type"] = identify_device(
            device.get("hostname", "Unknown"), manufacturer, is_gateway, is_local
        )
        if is_gateway:
            device["status"] = "Default gateway"
        results.append(device)

    results.sort(key=lambda item: ipaddress.ip_address(item["ip"]))
    return results


def analyze_local_device(ip: str, network: ipaddress.IPv4Network) -> dict:
    """Check a small list of common TCP ports on one selected local device."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise ValueError("Invalid IPv4 address.") from exc
    if address.version != 4 or address not in network:
        raise ValueError("The selected address is outside the active local subnet.")

    open_ports = []
    for port, service in COMMON_PORTS.items():
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.45)
                if sock.connect_ex((ip, port)) == 0:
                    open_ports.append({"port": port, "service": service, "protocol": "TCP"})
        except OSError:
            continue
    return {"ip": ip, "ping_response": ping_device(ip), "open_ports": open_ports}
