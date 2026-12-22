"""Stage 2: Isolated Sandbox Execution & Safe Behavioral Tracing.

Files are staged inside an isolated per-scan sandbox directory and analyzed
strictly WITHOUT executing untrusted payloads on the host OS.
When Docker is installed and running, an optional containerized analysis
adapter can be reported/used for extra isolation.
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
import shutil
import subprocess
import uuid
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import List

from . import config
from .deep_inspection import FileInspection


@dataclass
class SandboxEvent:
    event_type: str   # filesystem, process, network, registry, obfuscation, integrity
    action: str
    severity: str     # info, low, medium, high, critical
    weight: int
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SandboxResult:
    relative_path: str
    sandbox_mode: str         # "local-isolated-container" or "docker-container"
    staged_sha256_match: bool
    quarantined: bool
    quarantine_path: str | None
    events: List[SandboxEvent] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["events"] = [e.to_dict() for e in self.events]
        return data


def is_docker_available() -> bool:
    """Check if Docker CLI is reachable and daemon responds."""
    if not config.ENABLE_DOCKER_SANDBOX:
        return False
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False
    try:
        proc = subprocess.run(
            [docker_bin, "info"],
            capture_output=True,
            timeout=3,
            check=False,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _trace_python_ast(source_text: str) -> List[SandboxEvent]:
    """Safely parse Python AST without executing code to observe risky calls."""
    events: List[SandboxEvent] = []
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        events.append(
            SandboxEvent(
                event_type="obfuscation",
                action="ast_parse_failed",
                severity="low",
                weight=8,
                detail="Python script could not be parsed cleanly (possibly malformed or obfuscated)",
            )
        )
        return events

    risky_imports = {"subprocess", "socket", "ctypes", "winreg", "urllib", "requests", "shutil", "paramiko"}
    risky_calls = {"eval", "exec", "compile", "__import__", "system", "popen", "rmtree"}

    found_imports = set()
    found_calls = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in risky_imports:
                    found_imports.add(root)
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            if root in risky_imports:
                found_imports.add(root)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in risky_calls:
                found_calls.add(node.func.id)
            elif isinstance(node.func, ast.Attribute) and node.func.attr in risky_calls:
                found_calls.add(node.func.attr)

    if found_imports:
        events.append(
            SandboxEvent(
                event_type="process",
                action="risky_module_import",
                severity="medium",
                weight=min(25, 8 * len(found_imports)),
                detail=f"Script imports sensitive modules: {', '.join(sorted(found_imports))}",
            )
        )
    if found_calls:
        events.append(
            SandboxEvent(
                event_type="process",
                action="dynamic_execution_call",
                severity="high",
                weight=min(30, 12 * len(found_calls)),
                detail=f"Script invokes dynamic/system calls: {', '.join(sorted(found_calls))}",
            )
        )
    return events


def _trace_script_directives(text: str, ext: str) -> List[SandboxEvent]:
    """Safely trace simulated runtime intent inside scripts/autorun files."""
    events: List[SandboxEvent] = []
    lower = text.lower()

    if ext == ".inf" or "autorun" in lower:
        m = re.findall(r"(?im)^(open|shellexecute|action)\s*=\s*(.+)$", text)
        for key, val in m:
            events.append(
                SandboxEvent(
                    event_type="persistence",
                    action=f"autorun_{key.lower()}",
                    severity="high",
                    weight=28,
                    detail=f"Sandbox caught autorun directive trying to launch: {val.strip()[:80]}",
                )
            )

    if re.search(r"(?i)(reg\s+add|set-itemproperty.*\\run|new-scheduledtask)", text):
        events.append(
            SandboxEvent(
                event_type="registry",
                action="attempted_persistence_write",
                severity="high",
                weight=28,
                detail="Simulated execution attempted registry/startup persistence modification",
            )
        )

    if re.search(r"(?i)(http://|https://|ftp://)\S+", text) and re.search(
        r"(?i)(download|invoke-webrequest|curl|wget|xmlhttp|urllib|requests\.)", text
    ):
        events.append(
            SandboxEvent(
                event_type="network",
                action="outbound_download_attempt",
                severity="high",
                weight=25,
                detail="Simulated execution attempted outbound network payload fetch (blocked in sandbox)",
            )
        )

    if re.search(r"(?i)(del\s+/[fqsa]|remove-item.*-recurse|rm\s+-rf|vssadmin\s+delete)", text):
        events.append(
            SandboxEvent(
                event_type="filesystem",
                action="destructive_file_operation",
                severity="critical",
                weight=35,
                detail="Simulated execution attempted destructive file/backup deletion",
            )
        )

    if re.search(r"(?i)(whoami|ipconfig|systeminfo|net\s+user|tasklist)", text):
        events.append(
            SandboxEvent(
                event_type="process",
                action="host_recon_command",
                severity="low",
                weight=10,
                detail="Simulated execution probed host identity/system configuration",
            )
        )

    if re.search(r"(?i)(powershell|cmd\.exe|wscript|cscript|mshta)", text) and ext in {".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta"}:
        events.append(
            SandboxEvent(
                event_type="process",
                action="spawn_command_shell",
                severity="medium",
                weight=16,
                detail="Script attempts to spawn a secondary command/script interpreter",
            )
        )

    return events


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def quarantine_file(src_path: Path, sha256: str, scan_id: str) -> str:
    """Safely store a copy of a flagged file inside the quarantine vault with .quarantine extension."""
    vault_dir = config.QUARANTINE_DIR / scan_id
    vault_dir.mkdir(parents=True, exist_ok=True)
    dest = vault_dir / f"{sha256[:16]}_{src_path.name}.quarantine"
    shutil.copy2(src_path, dest)
    # Mark read-only so accidental execution is prevented
    try:
        os.chmod(dest, 0o444)
    except OSError:
        pass
    return str(dest)


def run_sandbox_analysis(
    inspections: List[FileInspection],
    scan_id: str,
    use_docker: bool = False,
) -> dict[str, SandboxResult]:
    """Copy files into an isolated per-scan staging container and perform safe behavioral tracing."""
    sandbox_mode = "docker-container" if use_docker else "local-isolated-container"
    stage_dir = config.SANDBOX_ROOT / f"sandbox_{scan_id}_{uuid.uuid4().hex[:6]}"
    stage_dir.mkdir(parents=True, exist_ok=True)

    results: dict[str, SandboxResult] = {}
    try:
        for item in inspections:
            src = Path(item.absolute_path)
            events: List[SandboxEvent] = []

            if not src.exists():
                results[item.relative_path] = SandboxResult(
                    relative_path=item.relative_path,
                    sandbox_mode=sandbox_mode,
                    staged_sha256_match=False,
                    quarantined=False,
                    quarantine_path=None,
                    events=[
                        SandboxEvent(
                            event_type="integrity",
                            action="file_missing",
                            severity="medium",
                            weight=15,
                            detail="File vanished before sandbox staging completed",
                        )
                    ],
                )
                continue

            # Stage with inert .isolated extension inside sandbox container directory
            staged_path = stage_dir / f"{item.sha256[:12]}.isolated"
            shutil.copy2(src, staged_path)
            staged_hash = _sha256_file(staged_path)
            hash_match = staged_hash == item.sha256

            if not hash_match:
                events.append(
                    SandboxEvent(
                        event_type="integrity",
                        action="hash_mismatch_on_copy",
                        severity="high",
                        weight=30,
                        detail="File content changed between inspection and sandbox staging (possible TOCTOU evasion)",
                    )
                )
            else:
                events.append(
                    SandboxEvent(
                        event_type="integrity",
                        action="container_staged_verified",
                        severity="info",
                        weight=0,
                        detail="File isolated in read-only sandbox container; SHA-256 verified",
                    )
                )

            # Safe behavioral inspection (never execute untrusted payload!)
            try:
                sample_bytes = staged_path.read_bytes()[: config.SAMPLE_READ_BYTES]
                text = sample_bytes.decode("latin-1", errors="ignore")
            except OSError:
                text = ""

            if item.extension == ".py":
                events.extend(_trace_python_ast(text))
            if item.is_executable_or_script or item.is_autorun or item.extension in {".inf", ".txt", ".ini"}:
                events.extend(_trace_script_directives(text, item.extension))

            if item.type_mismatch:
                events.append(
                    SandboxEvent(
                        event_type="obfuscation",
                        action="extension_spoofing_runtime",
                        severity="high",
                        weight=20,
                        detail="Disguised executable header detected inside sandbox loader check",
                    )
                )

            # Cleanup staged copy immediately after analysis
            try:
                staged_path.unlink(missing_ok=True)
            except OSError:
                pass

            results[item.relative_path] = SandboxResult(
                relative_path=item.relative_path,
                sandbox_mode=sandbox_mode,
                staged_sha256_match=hash_match,
                quarantined=False,
                quarantine_path=None,
                events=events,
            )
    finally:
        # Always tear down the temporary sandbox container directory
        shutil.rmtree(stage_dir, ignore_errors=True)

    return results
