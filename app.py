"""Local-only Flask dashboard for CyberShield."""

from __future__ import annotations

import ipaddress
import threading
from datetime import datetime

from flask import Flask, abort, jsonify, render_template, request

import scanner

app = Flask(__name__)

state_lock = threading.Lock()
scan_state = {
    "status": "idle",
    "message": "Start a scan to discover devices on your local network.",
    "devices": [],
    "last_scan": None,
    "network": None,
    "local_ip": None,
    "gateway": None,
}


@app.before_request
def restrict_to_local_browser():
    """Reject unexpected Host/Origin headers; the server is loopback-only."""
    allowed_hosts = {"127.0.0.1:5000", "localhost:5000"}
    if request.host not in allowed_hosts:
        abort(403)
    origin = request.headers.get("Origin")
    allowed_origins = {"http://127.0.0.1:5000", "http://localhost:5000"}
    if origin and origin not in allowed_origins:
        abort(403)


@app.after_request
def add_local_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
    )
    return response


def get_network_context():
    local_ip = scanner.get_local_ip()
    if not local_ip:
        raise RuntimeError("Could not detect a private local IPv4 address. Connect to your Wi-Fi and try again.")
    network = scanner.get_network(local_ip)
    if not scanner.is_private_ipv4(local_ip):
        raise RuntimeError("The detected address is not a private IPv4 address. Scanning was stopped.")
    return local_ip, scanner.get_gateway(), network


def run_scan():
    try:
        local_ip, gateway, network = get_network_context()
        with state_lock:
            scan_state.update({
                "status": "scanning",
                "message": f"Scanning your private network {network}…",
                "local_ip": local_ip,
                "gateway": gateway,
                "network": str(network),
            })

        devices = scanner.discover_devices(network, local_ip, gateway)
        now = datetime.now().astimezone().isoformat(timespec="seconds")

        with state_lock:
            scan_state.update({
                "status": "complete",
                "message": f"Discovery finished. {len(devices)} device(s) found by this scan.",
                "devices": devices,
                "last_scan": now,
                "local_ip": local_ip,
                "gateway": gateway,
                "network": str(network),
            })
    except Exception as exc:
        with state_lock:
            scan_state.update({"status": "error", "message": str(exc)})


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/status")
def api_status():
    with state_lock:
        snapshot = dict(scan_state)
        snapshot["devices"] = list(scan_state["devices"])
    if not snapshot["local_ip"]:
        try:
            local_ip, gateway, network = get_network_context()
            snapshot.update({"local_ip": local_ip, "gateway": gateway, "network": str(network)})
        except Exception:
            pass
    return jsonify(snapshot)


@app.post("/api/scan")
def api_scan():
    with state_lock:
        if scan_state["status"] == "scanning":
            return jsonify({"ok": False, "message": "A scan is already running."}), 409
        scan_state["status"] = "scanning"
        scan_state["message"] = "Preparing local network scan…"
    thread = threading.Thread(target=run_scan, daemon=True)
    thread.start()
    return jsonify({"ok": True, "message": "Local network scan started."}), 202


@app.post("/api/analyze")
def api_analyze():
    payload = request.get_json(silent=True) or {}
    ip = str(payload.get("ip", "")).strip()
    try:
        local_ip, _gateway, network = get_network_context()
        result = scanner.analyze_local_device(ip, network)
        return jsonify({"ok": True, "result": result})
    except ValueError as exc:
        return jsonify({"ok": False, "message": str(exc)}), 400
    except Exception as exc:
        return jsonify({"ok": False, "message": str(exc)}), 500


if __name__ == "__main__":
    # Bind only to loopback so this dashboard is not exposed to the LAN or internet.
    print("\nCyberShield dashboard: http://127.0.0.1:5000")
    print("This dashboard is available only on this Mac. Press Ctrl+C to stop.\n")
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
