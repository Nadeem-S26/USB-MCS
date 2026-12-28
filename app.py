"""Stage 6: Admin/User Dashboard & REST API for the USB Malware Container System."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request

from sample_usb_generator import generate_demo_usbs
from usb_container import config
from usb_container.database import Database
from usb_container.pipeline import run_container_scan
from usb_container.sandbox import is_docker_available
from usb_container.usb_monitor import list_connected_usb_drives
from usb_container.watcher import USBWatcher

app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
ASSET_VERSION = str(int(time.time()))
db = Database()
watcher = USBWatcher(db=db)


@app.after_request
def disable_api_cache(response):
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


@app.route("/")
def index():
    return render_template("dashboard.html", asset_version=ASSET_VERSION)


@app.route("/api/status")
def api_status():
    stats = db.get_dashboard_stats()
    return jsonify(
        {
            "stats": stats,
            "docker_available": is_docker_available(),
            "watcher": watcher.get_status(),
            "thresholds": {
                "allow_max": config.POLICY_ALLOW_MAX,
                "readonly_max": config.POLICY_READONLY_MAX,
            },
        }
    )


@app.route("/api/watcher")
def api_watcher():
    try:
        since_id = max(0, int(request.args.get("since_id", 0)))
    except ValueError:
        since_id = 0
    return jsonify(watcher.get_status(since_id=since_id))


@app.route("/api/watcher/settings", methods=["POST"])
def api_watcher_settings():
    payload = request.get_json(silent=True) or {}
    if "enabled" in payload:
        watcher.set_enabled(bool(payload["enabled"]))
    if "auto_scan" in payload:
        watcher.set_auto_scan(bool(payload["auto_scan"]))
    return jsonify(watcher.get_status())


@app.route("/api/usbs")
def api_usbs():
    physical = [d.to_dict() for d in list_connected_usb_drives()]
    demo_folders = []
    if config.DEMO_USB_DIR.exists():
        for entry in sorted(config.DEMO_USB_DIR.iterdir()):
            if entry.is_dir():
                demo_folders.append(
                    {
                        "name": entry.name,
                        "path": str(entry.resolve()),
                        "is_physical": False,
                    }
                )
    return jsonify({"physical_drives": physical, "demo_drives": demo_folders})


@app.route("/api/demo/generate", methods=["POST"])
def api_generate_demos():
    created = generate_demo_usbs()
    db.log_event(
        level="INFO",
        event_type="DEMO_GENERATED",
        message=f"Generated {len(created)} harmless demo USB folders for testing.",
    )
    return jsonify({"created": created})


@app.route("/api/scan", methods=["POST"])
def api_scan():
    payload = request.get_json(silent=True) or {}
    target_path = (payload.get("path") or "").strip()
    label = (payload.get("label") or "").strip() or None
    prefer_docker = bool(payload.get("prefer_docker", False))

    if not target_path:
        return jsonify({"error": "Missing target 'path' to scan."}), 400

    p = Path(target_path)
    if not p.exists() or not p.is_dir():
        return jsonify({"error": f"Path not found or is not a directory: {target_path}"}), 400

    try:
        report = run_container_scan(p, db=db, label=label, prefer_docker=prefer_docker)
        return jsonify(report)
    except Exception as exc:
        db.log_event(
            level="ERROR",
            event_type="SCAN_ERROR",
            message=f"Scan failed for {target_path}: {exc}",
        )
        return jsonify({"error": str(exc)}), 500


@app.route("/api/scans")
def api_scans():
    limit = min(100, max(1, int(request.args.get("limit", 30))))
    return jsonify({"scans": db.list_scans(limit=limit)})


@app.route("/api/scans/<scan_id>")
def api_scan_detail(scan_id: str):
    detail = db.get_scan_detail(scan_id)
    if not detail:
        return jsonify({"error": "Scan session not found."}), 404
    return jsonify(detail)


@app.route("/api/scans/<scan_id>/export/json")
def api_export_scan_json(scan_id: str):
    detail = db.get_scan_detail(scan_id)
    if not detail:
        return jsonify({"error": "Scan session not found."}), 404

    payload = {
        "report_type": "USB-MCS Containment Audit Report",
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "policy_thresholds": {
            "allow_max": config.POLICY_ALLOW_MAX,
            "readonly_max": config.POLICY_READONLY_MAX,
        },
        "scan": detail,
    }
    filename = f"{detail['scan_id']}_report.json"
    return Response(
        json.dumps(payload, indent=2),
        mimetype="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )


@app.route("/api/scans/<scan_id>/export/pdf")
def api_export_scan_pdf(scan_id: str):
    detail = db.get_scan_detail(scan_id)
    if not detail:
        return jsonify({"error": "Scan session not found."}), 404

    auto_print = request.args.get("print", "0") == "1"
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("T", " ").replace("+00:00", " UTC")
    return render_template(
        "report_print.html",
        scan=detail,
        generated_at=generated_at,
        auto_print=auto_print,
        thresholds={
            "allow_max": config.POLICY_ALLOW_MAX,
            "readonly_max": config.POLICY_READONLY_MAX,
        },
    )


@app.route("/api/infections")
def api_infections():
    return jsonify({"infections": db.list_infections()})


@app.route("/api/devices")
def api_devices():
    return jsonify({"devices": db.list_devices()})


@app.route("/api/logs")
def api_logs():
    limit = min(200, max(1, int(request.args.get("limit", 80))))
    return jsonify({"logs": db.list_logs(limit=limit)})


if __name__ == "__main__":
    # Auto-create harmless demo USBs on first run so the dashboard works out of the box
    if not config.DEMO_USB_DIR.exists():
        generate_demo_usbs()
    watcher.start()
    print("=" * 60)
    print(" USB Malware Container System Dashboard")
    print(" Auto USB Plug-In Detection: ACTIVE (every 2.0s)")
    print(" Open: http://127.0.0.1:5000")
    print("=" * 60)
    try:
        app.run(host="127.0.0.1", port=5000, debug=False)
    finally:
        watcher.stop()
