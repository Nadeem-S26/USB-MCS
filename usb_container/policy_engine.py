"""Stage 4: Security Policy Decision Engine (ALLOW / READ_ONLY / BLOCK)."""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import List

from . import config
from .behavior_engine import BehaviorSummary


@dataclass
class PolicyDecision:
    action: str                  # "ALLOW", "READ_ONLY", or "BLOCK"
    risk_score: int
    severity: str
    reasons: List[str]
    recommended_controls: List[str]
    quarantine_candidates: List[str]

    def to_dict(self) -> dict:
        return asdict(self)


def evaluate_policy(summary: BehaviorSummary) -> PolicyDecision:
    """Apply hard security rules + risk thresholds to produce ALLOW / READ_ONLY / BLOCK."""
    reasons: List[str] = []
    controls: List[str] = []
    quarantine_candidates: List[str] = [
        f.relative_path for f in summary.file_assessments if f.risk_score >= 60
    ]

    # Check hard-block conditions first
    has_known_sig = any("KnownSignature" in f.categories for f in summary.file_assessments)
    has_masquerade = any("Masquerading" in f.categories for f in summary.file_assessments)
    has_autorun = any(
        any(ev.get("action", "").startswith("autorun_") for ev in f.sandbox_events)
        for f in summary.file_assessments
    )

    if has_known_sig:
        reasons.append("Known malicious/test signature hash matched.")
    if has_masquerade:
        reasons.append("Disguised executable or double-extension masquerading detected.")
    if has_autorun:
        reasons.append("Active autorun persistence directive detected.")

    if (
        summary.device_risk_score > config.POLICY_READONLY_MAX
        or summary.malicious_files > 0
        or has_known_sig
    ):
        action = "BLOCK"
        if not reasons:
            reasons.append(
                f"Device risk score ({summary.device_risk_score}/100) exceeded Block threshold ({config.POLICY_READONLY_MAX})."
            )
        controls = [
            "USB mount/transfer access denied",
            "High-risk files isolated in quarantine vault",
            "Security alert logged for administrator review",
            "Repeat-infection hash fingerprint added to tracker",
        ]
    elif summary.device_risk_score > config.POLICY_ALLOW_MAX or summary.suspicious_files > 0:
        action = "READ_ONLY"
        if not reasons:
            reasons.append(
                f"Device risk score ({summary.device_risk_score}/100) falls in Read-Only inspection range ({config.POLICY_ALLOW_MAX + 1}-{config.POLICY_READONLY_MAX})."
            )
        controls = [
            "Allow viewing/copying verified safe files only",
            "Block write-back and direct execution from USB",
            "Prompt user/admin before opening flagged scripts or macros",
        ]
    else:
        action = "ALLOW"
        reasons.append(
            f"All {summary.total_files} file(s) passed Deep Inspection and Sandbox checks (score {summary.device_risk_score}/100)."
        )
        controls = [
            "Full read/write transfer permitted",
            "Scan record retained in audit log",
        ]

    return PolicyDecision(
        action=action,
        risk_score=summary.device_risk_score,
        severity=summary.severity,
        reasons=reasons,
        recommended_controls=controls,
        quarantine_candidates=quarantine_candidates,
    )
