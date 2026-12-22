"""Stage 5: Logging & Infection Tracking (SQLite persistence)."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, List, Optional

from . import config


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Database:
    def __init__(self, db_path: Path = config.DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT PRIMARY KEY,
                    label TEXT,
                    serial TEXT,
                    filesystem TEXT,
                    is_physical INTEGER DEFAULT 0,
                    first_seen TEXT,
                    last_seen TEXT,
                    scan_count INTEGER DEFAULT 0,
                    last_decision TEXT
                );

                CREATE TABLE IF NOT EXISTS scan_sessions (
                    scan_id TEXT PRIMARY KEY,
                    device_id TEXT,
                    target_path TEXT,
                    label TEXT,
                    sandbox_mode TEXT,
                    started_at TEXT,
                    completed_at TEXT,
                    total_files INTEGER,
                    clean_files INTEGER,
                    suspicious_files INTEGER,
                    malicious_files INTEGER,
                    risk_score INTEGER,
                    severity TEXT,
                    policy_action TEXT,
                    reasons_json TEXT,
                    controls_json TEXT,
                    categories_json TEXT,
                    truncated INTEGER DEFAULT 0,
                    FOREIGN KEY (device_id) REFERENCES devices(device_id)
                );

                CREATE TABLE IF NOT EXISTS file_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT,
                    device_id TEXT,
                    relative_path TEXT,
                    filename TEXT,
                    sha256 TEXT,
                    size_bytes INTEGER,
                    entropy REAL,
                    detected_type TEXT,
                    risk_score INTEGER,
                    severity TEXT,
                    categories_json TEXT,
                    indicators_json TEXT,
                    findings_json TEXT,
                    sandbox_events_json TEXT,
                    quarantined INTEGER DEFAULT 0,
                    quarantine_path TEXT,
                    scanned_at TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scan_sessions(scan_id)
                );

                CREATE TABLE IF NOT EXISTS known_infections (
                    sha256 TEXT PRIMARY KEY,
                    threat_label TEXT,
                    first_seen TEXT,
                    last_seen TEXT,
                    seen_count INTEGER DEFAULT 1,
                    affected_devices_json TEXT
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    level TEXT,
                    event_type TEXT,
                    scan_id TEXT,
                    device_id TEXT,
                    message TEXT
                );
                """
            )

    def get_known_bad_hashes(self) -> dict[str, str]:
        """Return static test bad hashes merged with previously tracked infection hashes."""
        combined = dict(config.TEST_BAD_HASHES)
        with self._connect() as conn:
            rows = conn.execute("SELECT sha256, threat_label FROM known_infections").fetchall()
            for r in rows:
                combined[r["sha256"]] = r["threat_label"]
        return combined

    def log_event(
        self,
        level: str,
        event_type: str,
        message: str,
        scan_id: Optional[str] = None,
        device_id: Optional[str] = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (timestamp, level, event_type, scan_id, device_id, message)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (_utc_now(), level, event_type, scan_id, device_id, message),
            )

    def save_scan_result(self, report: dict) -> None:
        now = _utc_now()
        device = report["device"]
        policy = report["policy"]
        summary = report["behavior"]
        scan_id = report["scan_id"]

        with self._connect() as conn:
            existing_dev = conn.execute(
                "SELECT scan_count FROM devices WHERE device_id = ?", (device["device_id"],)
            ).fetchone()
            if existing_dev:
                conn.execute(
                    """
                    UPDATE devices
                    SET label = ?, last_seen = ?, scan_count = ?, last_decision = ?
                    WHERE device_id = ?
                    """,
                    (
                        device["label"],
                        now,
                        existing_dev["scan_count"] + 1,
                        policy["action"],
                        device["device_id"],
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO devices (
                        device_id, label, serial, filesystem, is_physical,
                        first_seen, last_seen, scan_count, last_decision
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        device["device_id"],
                        device["label"],
                        device["serial"],
                        device["filesystem"],
                        int(bool(device["is_physical"])),
                        now,
                        now,
                        1,
                        policy["action"],
                    ),
                )

            conn.execute(
                """
                INSERT INTO scan_sessions (
                    scan_id, device_id, target_path, label, sandbox_mode,
                    started_at, completed_at, total_files, clean_files,
                    suspicious_files, malicious_files, risk_score, severity,
                    policy_action, reasons_json, controls_json, categories_json, truncated
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    device["device_id"],
                    device["path"],
                    device["label"],
                    report["sandbox_mode"],
                    report["started_at"],
                    report["completed_at"],
                    summary["total_files"],
                    summary["clean_files"],
                    summary["suspicious_files"],
                    summary["malicious_files"],
                    summary["device_risk_score"],
                    summary["severity"],
                    policy["action"],
                    json.dumps(policy["reasons"]),
                    json.dumps(policy["recommended_controls"]),
                    json.dumps(summary["category_counts"]),
                    int(bool(report.get("truncated", False))),
                ),
            )

            for f in summary["file_assessments"]:
                conn.execute(
                    """
                    INSERT INTO file_reports (
                        scan_id, device_id, relative_path, filename, sha256,
                        size_bytes, entropy, detected_type, risk_score, severity,
                        categories_json, indicators_json, findings_json,
                        sandbox_events_json, quarantined, quarantine_path, scanned_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        device["device_id"],
                        f["relative_path"],
                        f["filename"],
                        f["sha256"],
                        f["size_bytes"],
                        f["entropy"],
                        f["detected_type"],
                        f["risk_score"],
                        f["severity"],
                        json.dumps(f["categories"]),
                        json.dumps(f["indicators"]),
                        json.dumps(f["findings"]),
                        json.dumps(f["sandbox_events"]),
                        int(bool(f["quarantined"])),
                        f["quarantine_path"],
                        now,
                    ),
                )

                # Track high-risk hashes for cross-device infection tracking
                if f["risk_score"] >= 60:
                    threat_label = (
                        f"Tracked Threat ({', '.join(f['categories'][:2])})"
                        if f["categories"]
                        else "High-Risk File"
                    )
                    row = conn.execute(
                        "SELECT seen_count, affected_devices_json FROM known_infections WHERE sha256 = ?",
                        (f["sha256"],),
                    ).fetchone()
                    if row:
                        devices_list = json.loads(row["affected_devices_json"] or "[]")
                        if device["device_id"] not in devices_list:
                            devices_list.append(device["device_id"])
                        conn.execute(
                            """
                            UPDATE known_infections
                            SET last_seen = ?, seen_count = ?, affected_devices_json = ?
                            WHERE sha256 = ?
                            """,
                            (now, row["seen_count"] + 1, json.dumps(devices_list), f["sha256"]),
                        )
                    else:
                        conn.execute(
                            """
                            INSERT INTO known_infections (
                                sha256, threat_label, first_seen, last_seen, seen_count, affected_devices_json
                            ) VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (f["sha256"], threat_label, now, now, 1, json.dumps([device["device_id"]])),
                        )

            level = {"ALLOW": "INFO", "READ_ONLY": "WARNING", "BLOCK": "CRITICAL"}.get(policy["action"], "INFO")
            conn.execute(
                """
                INSERT INTO audit_logs (timestamp, level, event_type, scan_id, device_id, message)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    level,
                    "POLICY_DECISION",
                    scan_id,
                    device["device_id"],
                    f"Device '{device['label']}' -> {policy['action']} (score {summary['device_risk_score']}/100, {summary['malicious_files']} blocked, {summary['suspicious_files']} suspicious)",
                ),
            )

    def get_dashboard_stats(self) -> dict:
        with self._connect() as conn:
            total_scans = conn.execute("SELECT COUNT(*) FROM scan_sessions").fetchone()[0]
            allowed = conn.execute("SELECT COUNT(*) FROM scan_sessions WHERE policy_action = 'ALLOW'").fetchone()[0]
            read_only = conn.execute("SELECT COUNT(*) FROM scan_sessions WHERE policy_action = 'READ_ONLY'").fetchone()[0]
            blocked = conn.execute("SELECT COUNT(*) FROM scan_sessions WHERE policy_action = 'BLOCK'").fetchone()[0]
            quarantined = conn.execute("SELECT COUNT(*) FROM file_reports WHERE quarantined = 1").fetchone()[0]
            tracked_threats = conn.execute("SELECT COUNT(*) FROM known_infections").fetchone()[0]
            devices = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        return {
            "total_scans": total_scans,
            "allowed": allowed,
            "read_only": read_only,
            "blocked": blocked,
            "quarantined_files": quarantined,
            "tracked_threats": tracked_threats,
            "known_devices": devices,
        }

    def list_scans(self, limit: int = 30) -> List[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scan_sessions ORDER BY completed_at DESC LIMIT ?", (limit,)
            ).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            d["reasons"] = json.loads(d.pop("reasons_json") or "[]")
            d["controls"] = json.loads(d.pop("controls_json") or "[]")
            d["categories"] = json.loads(d.pop("categories_json") or "{}")
            results.append(d)
        return results

    def get_scan_detail(self, scan_id: str) -> Optional[dict]:
        with self._connect() as conn:
            scan = conn.execute("SELECT * FROM scan_sessions WHERE scan_id = ?", (scan_id,)).fetchone()
            if not scan:
                return None
            files = conn.execute(
                "SELECT * FROM file_reports WHERE scan_id = ? ORDER BY risk_score DESC", (scan_id,)
            ).fetchall()
        s = dict(scan)
        s["reasons"] = json.loads(s.pop("reasons_json") or "[]")
        s["controls"] = json.loads(s.pop("controls_json") or "[]")
        s["categories"] = json.loads(s.pop("categories_json") or "{}")
        file_list = []
        for f in files:
            fd = dict(f)
            fd["categories"] = json.loads(fd.pop("categories_json") or "[]")
            fd["indicators"] = json.loads(fd.pop("indicators_json") or "[]")
            fd["findings"] = json.loads(fd.pop("findings_json") or "[]")
            fd["sandbox_events"] = json.loads(fd.pop("sandbox_events_json") or "[]")
            file_list.append(fd)
        s["files"] = file_list
        return s

    def list_infections(self) -> List[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM known_infections ORDER BY last_seen DESC"
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["affected_devices"] = json.loads(d.pop("affected_devices_json") or "[]")
            out.append(d)
        return out

    def list_logs(self, limit: int = 80) -> List[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def list_devices(self) -> List[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM devices ORDER BY last_seen DESC"
            ).fetchall()
        return [dict(r) for r in rows]
