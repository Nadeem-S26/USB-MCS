"""Background USB plug-in detector with automatic containment scanning."""

from __future__ import annotations

import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Deque, Optional

from . import config
from .database import Database
from .pipeline import run_container_scan
from .usb_monitor import USBDevice, list_connected_usb_drives


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class USBWatcher:
    """Polls Windows removable drives and triggers containment scans on newly inserted USBs."""

    def __init__(
        self,
        db: Database,
        poll_interval: float = config.USB_POLL_INTERVAL_SECONDS,
        auto_scan: bool = config.AUTO_SCAN_ON_INSERT,
    ) -> None:
        self.db = db
        self.poll_interval = max(0.5, float(poll_interval))
        self.auto_scan = bool(auto_scan)

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._enabled = True

        self._known_drives: dict[str, USBDevice] = {}
        self._active_scan_device: Optional[str] = None
        self._last_poll_at: Optional[str] = None
        self._event_seq = 0
        self._events: Deque[dict] = deque(maxlen=40)

    def _record_event(
        self,
        event_type: str,
        message: str,
        device_id: Optional[str] = None,
        label: Optional[str] = None,
        path: Optional[str] = None,
        scan_id: Optional[str] = None,
        policy_action: Optional[str] = None,
        risk_score: Optional[int] = None,
    ) -> dict:
        with self._lock:
            self._event_seq += 1
            ev = {
                "id": self._event_seq,
                "type": event_type,
                "timestamp": _utc_now(),
                "device_id": device_id,
                "label": label,
                "path": path,
                "scan_id": scan_id,
                "policy_action": policy_action,
                "risk_score": risk_score,
                "message": message,
            }
            self._events.append(ev)
            return ev

    def start(self) -> None:
        """Start the background watcher thread (idempotent)."""
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop_event.clear()
            # Baseline currently attached drives so startup does not re-scan existing media
            try:
                initial = list_connected_usb_drives()
                self._known_drives = {d.device_id: d for d in initial}
            except Exception:
                self._known_drives = {}
            self._last_poll_at = _utc_now()
            self._thread = threading.Thread(target=self._run_loop, name="usb-watcher", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        """Stop the background watcher thread cleanly."""
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def set_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._enabled = bool(enabled)
        state_str = "resumed" if enabled else "paused"
        self.db.log_event(
            level="INFO",
            event_type="WATCHER_STATE",
            message=f"Auto USB plug-in detection {state_str}.",
        )
        self._record_event("watcher_state", f"Auto USB detection {state_str}")

    def set_auto_scan(self, auto_scan: bool) -> None:
        with self._lock:
            self.auto_scan = bool(auto_scan)
        mode_str = "enabled" if auto_scan else "disabled"
        self.db.log_event(
            level="INFO",
            event_type="WATCHER_POLICY",
            message=f"Automatic containment scan on USB plug-in {mode_str}.",
        )
        self._record_event("watcher_state", f"Auto-scan on insert {mode_str}")

    def poll_once(self) -> None:
        """Perform a single detection cycle comparing current USB drives against baseline."""
        with self._lock:
            if not self._enabled:
                return
            auto_scan_now = self.auto_scan

        try:
            current_list = list_connected_usb_drives()
        except Exception as exc:
            self._record_event("error", f"USB poll error: {exc}")
            return

        current_map = {d.device_id: d for d in current_list}

        with self._lock:
            added_ids = [did for did in current_map if did not in self._known_drives]
            removed_ids = [did for did in self._known_drives if did not in current_map]
            removed_devices = [self._known_drives[did] for did in removed_ids]
            self._known_drives = current_map
            self._last_poll_at = _utc_now()

        # Handle unplugged drives
        for dev in removed_devices:
            msg = f"USB disconnected: '{dev.label}' ({dev.path})"
            self.db.log_event(
                level="INFO",
                event_type="USB_DISCONNECTED",
                device_id=dev.device_id,
                message=msg,
            )
            self._record_event(
                "disconnected",
                msg,
                device_id=dev.device_id,
                label=dev.label,
                path=dev.path,
            )

        # Handle newly inserted drives
        for did in added_ids:
            dev = current_map[did]
            msg = f"USB plugged in: '{dev.label}' ({dev.path})"
            self.db.log_event(
                level="INFO",
                event_type="USB_CONNECTED",
                device_id=dev.device_id,
                message=msg,
            )
            self._record_event(
                "connected",
                msg,
                device_id=dev.device_id,
                label=dev.label,
                path=dev.path,
            )

            if auto_scan_now:
                self._scan_inserted_drive(dev)

    def _scan_inserted_drive(self, dev: USBDevice) -> None:
        with self._lock:
            self._active_scan_device = dev.label
        try:
            # Brief settle delay so Windows finishes mounting the volume filesystem
            time.sleep(0.8)
            report = run_container_scan(dev.path, db=self.db, label=dev.label)
            action = report["policy"]["action"]
            score = report["behavior"]["device_risk_score"]
            self._record_event(
                "scan_complete",
                f"Auto-scan complete for '{dev.label}' → {action} ({score}/100)",
                device_id=dev.device_id,
                label=dev.label,
                path=dev.path,
                scan_id=report["scan_id"],
                policy_action=action,
                risk_score=score,
            )
        except Exception as exc:
            err_msg = f"Auto-scan failed for '{dev.label}': {exc}"
            self.db.log_event(
                level="ERROR",
                event_type="AUTO_SCAN_ERROR",
                device_id=dev.device_id,
                message=err_msg,
            )
            self._record_event(
                "error",
                err_msg,
                device_id=dev.device_id,
                label=dev.label,
                path=dev.path,
            )
        finally:
            with self._lock:
                self._active_scan_device = None

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self.poll_once()
            self._stop_event.wait(self.poll_interval)

    def get_status(self, since_id: int = 0) -> dict:
        with self._lock:
            events = [e for e in self._events if e["id"] > since_id]
            return {
                "enabled": self._enabled,
                "running": bool(self._thread and self._thread.is_alive()),
                "auto_scan": self.auto_scan,
                "poll_interval": self.poll_interval,
                "connected_count": len(self._known_drives),
                "active_scan_device": self._active_scan_device,
                "last_poll_at": self._last_poll_at,
                "latest_event_id": self._event_seq,
                "events": events,
            }
