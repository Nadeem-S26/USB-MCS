"""Full 6-stage USB Malware Container System pipeline orchestrator."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .behavior_engine import analyze_behavior
from .database import Database
from .deep_inspection import inspect_directory
from .policy_engine import evaluate_policy
from .sandbox import is_docker_available, quarantine_file, run_sandbox_analysis
from .usb_monitor import describe_target_path


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run_container_scan(
    target_path: str | Path,
    db: Database,
    label: Optional[str] = None,
    prefer_docker: bool = False,
) -> dict:
    """Execute the full workflow on a USB drive or test folder:
    Deep Inspection -> Sandbox Execution -> Behavior Analysis -> Policy Decision -> Logging & Tracking.
    """
    started_at = _utc_now()
    scan_id = f"SCAN-{uuid.uuid4().hex[:8].upper()}"
    device = describe_target_path(target_path, label=label)

    db.log_event(
        level="INFO",
        event_type="SCAN_STARTED",
        scan_id=scan_id,
        device_id=device.device_id,
        message=f"Containment scan started for '{device.label}' ({device.path})",
    )

    # Stage 1: Deep Inspection
    known_bad_hashes = db.get_known_bad_hashes()
    inspections, truncated = inspect_directory(Path(device.path), known_bad_hashes)

    # Stage 2: Sandbox Execution (safe isolated container staging + trace analysis)
    use_docker = bool(prefer_docker and is_docker_available())
    sandbox_mode = "docker-container" if use_docker else "local-isolated-container"
    sandbox_results = run_sandbox_analysis(inspections, scan_id=scan_id, use_docker=use_docker)

    # Stage 3: Behavior Analysis Engine
    behavior_summary = analyze_behavior(inspections, sandbox_results)

    # Stage 4: Security Policy Decision Engine
    policy_decision = evaluate_policy(behavior_summary)

    # Quarantine any high-risk files safely (copy-only into vault with read-only permissions)
    inspection_map = {item.relative_path: item for item in inspections}
    for assessment in behavior_summary.file_assessments:
        if assessment.relative_path in policy_decision.quarantine_candidates:
            src_item = inspection_map.get(assessment.relative_path)
            if src_item:
                try:
                    q_path = quarantine_file(
                        Path(src_item.absolute_path),
                        src_item.sha256,
                        scan_id=scan_id,
                    )
                    assessment.quarantined = True
                    assessment.quarantine_path = q_path
                except OSError:
                    pass

    completed_at = _utc_now()

    report = {
        "scan_id": scan_id,
        "device": device.to_dict(),
        "sandbox_mode": sandbox_mode,
        "docker_available": is_docker_available(),
        "started_at": started_at,
        "completed_at": completed_at,
        "truncated": truncated,
        "behavior": behavior_summary.to_dict(),
        "policy": policy_decision.to_dict(),
    }

    # Stage 5: Logging & Infection Tracking
    db.save_scan_result(report)
    return report
