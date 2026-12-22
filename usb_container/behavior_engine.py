"""Stage 3: Behavior Analysis Engine.

Combines Stage 1 (Deep Inspection) findings and Stage 2 (Sandbox Execution)
trace events into transparent per-file and device-level risk scores.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import List

from .deep_inspection import FileInspection
from .sandbox import SandboxResult


@dataclass
class FileBehaviorAssessment:
    relative_path: str
    filename: str
    sha256: str
    size_bytes: int
    entropy: float
    detected_type: str
    risk_score: int               # 0 - 100
    severity: str                 # clean, low, medium, high, critical
    categories: List[str] = field(default_factory=list)
    indicators: List[str] = field(default_factory=list)
    sandbox_mode: str = "local-isolated-container"
    quarantined: bool = False
    quarantine_path: str | None = None
    findings: List[dict] = field(default_factory=list)
    sandbox_events: List[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class BehaviorSummary:
    device_risk_score: int
    severity: str
    total_files: int
    clean_files: int
    suspicious_files: int
    malicious_files: int
    category_counts: dict[str, int]
    file_assessments: List[FileBehaviorAssessment]

    def to_dict(self) -> dict:
        data = asdict(self)
        data["file_assessments"] = [f.to_dict() for f in self.file_assessments]
        return data


def _classify_score(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    if score >= 10:
        return "low"
    return "clean"


def analyze_behavior(
    inspections: List[FileInspection],
    sandbox_results: dict[str, SandboxResult],
) -> BehaviorSummary:
    """Compute behavior risk scores and category summaries across all scanned files."""
    assessments: List[FileBehaviorAssessment] = []
    category_counts: dict[str, int] = {}
    clean_count = 0
    suspicious_count = 0
    malicious_count = 0

    for item in inspections:
        sb = sandbox_results.get(item.relative_path)
        total_weight = 0
        categories: List[str] = []
        indicators: List[str] = []

        for finding in item.findings:
            total_weight += finding.weight
            if finding.category not in categories:
                categories.append(finding.category)
            indicators.append(finding.message)
            category_counts[finding.category] = category_counts.get(finding.category, 0) + 1

        sb_events = []
        sb_mode = "local-isolated-container"
        if sb:
            sb_mode = sb.sandbox_mode
            for event in sb.events:
                sb_events.append(event.to_dict())
                if event.weight > 0:
                    total_weight += event.weight
                    cat = event.event_type.capitalize()
                    if cat not in categories:
                        categories.append(cat)
                    indicators.append(f"[Sandbox] {event.detail}")
                    category_counts[cat] = category_counts.get(cat, 0) + 1

        # Cap individual file score at 100
        score = min(100, total_weight)
        severity = _classify_score(score)

        if score >= 60:
            malicious_count += 1
        elif score >= 25:
            suspicious_count += 1
        else:
            clean_count += 1

        assessments.append(
            FileBehaviorAssessment(
                relative_path=item.relative_path,
                filename=item.filename,
                sha256=item.sha256,
                size_bytes=item.size_bytes,
                entropy=item.entropy,
                detected_type=item.detected_type,
                risk_score=score,
                severity=severity,
                categories=categories,
                indicators=indicators,
                sandbox_mode=sb_mode,
                quarantined=sb.quarantined if sb else False,
                quarantine_path=sb.quarantine_path if sb else None,
                findings=[f.to_dict() for f in item.findings],
                sandbox_events=sb_events,
            )
        )

    # Device-level risk score: max file risk + small cumulative bump for multiple risky files
    if not assessments:
        device_score = 0
    else:
        max_score = max(a.risk_score for a in assessments)
        multi_file_bump = min(20, (suspicious_count + malicious_count - 1) * 5) if (suspicious_count + malicious_count) > 1 else 0
        device_score = min(100, max_score + multi_file_bump)

    return BehaviorSummary(
        device_risk_score=device_score,
        severity=_classify_score(device_score),
        total_files=len(assessments),
        clean_files=clean_count,
        suspicious_files=suspicious_count,
        malicious_files=malicious_count,
        category_counts=category_counts,
        file_assessments=sorted(assessments, key=lambda a: a.risk_score, reverse=True),
    )
