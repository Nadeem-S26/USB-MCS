"""Stage 1: Deep Inspection (static analysis without executing untrusted files)."""

from __future__ import annotations

import hashlib
import math
import os
import re
import stat
import zipfile
from collections import Counter
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import List, Optional

from . import config

# Magic byte signatures -> expected file categories
MAGIC_SIGNATURES = [
    (b"MZ", "executable", "PE/MZ Windows Executable"),
    (b"\x7fELF", "executable", "ELF Linux Executable"),
    (b"%PDF-", "pdf", "PDF Document"),
    (b"PK\x03\x04", "zip_office", "ZIP/OOXML Archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole_office", "OLE2 Compound Document"),
    (b"\x89PNG\r\n\x1a\n", "image", "PNG Image"),
    (b"\xff\xd8\xff", "image", "JPEG Image"),
    (b"GIF87a", "image", "GIF Image"),
    (b"GIF89a", "image", "GIF Image"),
    (b"Rar!\x1a\x07", "archive", "RAR Archive"),
    (b"7z\xbc\xaf\x27\x1c", "archive", "7-Zip Archive"),
]

# Harmless static pattern rules (keyword/regex, category, severity weight, description)
STATIC_PATTERNS = [
    (r"(?i)powershell\s+.*(-enc|-encodedcommand|bypass|hidden)", "Execution", 30, "Suspicious PowerShell execution flag"),
    (r"(?i)(cmd\.exe\s*/c|wscript\.exe|cscript\.exe|mshta\.exe)", "Execution", 22, "Script/command interpreter invocation"),
    (r"(?i)(invoke-webrequest|downloadstring|urlmon|wget\s+http|curl\s+http)", "Network", 22, "Remote payload download reference"),
    (r"(?i)(hkcu\\software\\microsoft\\windows\\currentversion\\run|hklm\\.*\\run|schtasks\s+/create)", "Persistence", 28, "Startup/persistence registry or scheduled task reference"),
    (r"(?i)(open\s*=\s*|shellexecute\s*=\s*)", "Persistence", 30, "Autorun directive detected"),
    (r"(?i)(base64\.b64decode|frombase64string|atob\s*\()", "Obfuscation", 18, "Encoded/obfuscated content decoder reference"),
    (r"(?i)(virtualalloc|writeprocessmemory|createremotethread|loadlibrarya)", "Injection", 35, "Process memory manipulation API string"),
    (r"(?i)(auto_open|autoopen|workbook_open|document_open)", "Macro", 26, "Auto-executing document macro indicator"),
    (r"(?i)(subprocess\.popen|os\.system|eval\s*\(|exec\s*\()", "Execution", 16, "Dynamic code/process execution call"),
    (r"(?i)(shadowcopy\s+delete|vssadmin\s+delete|bcdedit\s+/set)", "RansomwareIndicator", 40, "Recovery/shadow-copy tampering command reference"),
    (r"(?i)(usb_malware_test_marker|x5o!p%@ap\[4\\pzx54\(p\^\)7cc\)7\})", "KnownSignature", 85, "Test malware signature marker detected"),
]

COMPILED_PATTERNS = [
    (re.compile(pat), cat, weight, desc) for pat, cat, weight, desc in STATIC_PATTERNS
]


@dataclass
class InspectionFinding:
    code: str
    category: str
    severity: str  # info, low, medium, high, critical
    weight: int
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FileInspection:
    relative_path: str
    absolute_path: str
    filename: str
    extension: str
    size_bytes: int
    sha256: str
    md5: str
    entropy: float
    detected_type: str
    is_hidden: bool
    has_double_extension: bool
    is_autorun: bool
    is_executable_or_script: bool
    type_mismatch: bool
    pe_info: Optional[dict] = None
    findings: List[InspectionFinding] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


def compute_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 to 8.0) for a byte sample."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def compute_hashes(file_path: Path) -> tuple[str, str]:
    """Compute SHA-256 and MD5 hashes of a file safely in chunks."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            sha256.update(chunk)
            md5.update(chunk)
    return sha256.hexdigest(), md5.hexdigest()


def detect_magic_type(header: bytes) -> tuple[str, str]:
    """Return (category, human_label) based on magic bytes."""
    for sig, cat, label in MAGIC_SIGNATURES:
        if header.startswith(sig):
            return cat, label
    return "unknown", "Generic / Text / Unknown"


def parse_pe_summary(data: bytes) -> Optional[dict]:
    """Lightweight PE header sanity parser (no execution)."""
    if len(data) < 64 or not data.startswith(b"MZ"):
        return None
    try:
        pe_offset = int.from_bytes(data[0x3C:0x40], "little")
        if pe_offset + 24 > len(data):
            return {"valid_mz": True, "valid_pe": False, "note": "Truncated PE header"}
        if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
            return {"valid_mz": True, "valid_pe": False, "note": "MZ header without PE signature"}
        machine = int.from_bytes(data[pe_offset + 4 : pe_offset + 6], "little")
        num_sections = int.from_bytes(data[pe_offset + 6 : pe_offset + 8], "little")
        arch = {0x014C: "x86", 0x8664: "x64", 0xAA64: "ARM64"}.get(machine, f"0x{machine:04X}")
        return {
            "valid_mz": True,
            "valid_pe": True,
            "architecture": arch,
            "sections": num_sections,
        }
    except Exception:
        return {"valid_mz": True, "valid_pe": False, "note": "Malformed header"}


def _is_hidden_file(file_path: Path) -> bool:
    if file_path.name.startswith("."):
        return True
    if os.name == "nt":
        try:
            attrs = os.stat(file_path).st_file_attributes
            return bool(attrs & stat.FILE_ATTRIBUTE_HIDDEN)
        except Exception:
            return False
    return False


def _has_double_extension(filename: str) -> bool:
    parts = filename.lower().split(".")
    if len(parts) < 3:
        return False
    last = "." + parts[-1]
    prev = "." + parts[-2]
    return (last in config.EXECUTABLE_EXTENSIONS or last in config.SCRIPT_EXTENSIONS) and (
        prev in config.DOCUMENT_EXTENSIONS
    )


def _severity_from_weight(weight: int) -> str:
    if weight >= 60:
        return "critical"
    if weight >= 30:
        return "high"
    if weight >= 18:
        return "medium"
    if weight >= 10:
        return "low"
    return "info"


def inspect_zip_archive(
    file_path: Path,
    ext: str,
    known_bad_hashes: dict[str, str],
) -> List[InspectionFinding]:
    """Safely inspect ZIP / OOXML / JAR archives strictly in memory (never extracts to disk)."""
    findings: List[InspectionFinding] = []
    nested_archive_exts = {".zip", ".rar", ".7z", ".tar", ".gz"}

    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            infos = zf.infolist()

            if len(infos) > config.ARCHIVE_MAX_ENTRIES:
                findings.append(
                    InspectionFinding(
                        code="ARCHIVE_EXCESSIVE_ENTRIES",
                        category="Archive",
                        severity="high",
                        weight=28,
                        message=f"Archive contains {len(infos)} entries (exceeds limit {config.ARCHIVE_MAX_ENTRIES})",
                    )
                )

            total_uncompressed = sum(i.file_size for i in infos)
            total_compressed = sum(i.compress_size for i in infos)
            if total_uncompressed > config.ARCHIVE_MAX_UNCOMPRESSED_BYTES:
                findings.append(
                    InspectionFinding(
                        code="ARCHIVE_ZIP_BOMB_SIZE",
                        category="Archive",
                        severity="critical",
                        weight=55,
                        message=f"Archive expands to {total_uncompressed // (1024 * 1024)} MB (possible zip bomb)",
                    )
                )
            elif total_compressed > 0 and total_uncompressed > 1024 * 1024:
                ratio = total_uncompressed / total_compressed
                if ratio >= config.ARCHIVE_MAX_RATIO:
                    findings.append(
                        InspectionFinding(
                            code="ARCHIVE_ZIP_BOMB_RATIO",
                            category="Archive",
                            severity="critical",
                            weight=50,
                            message=f"Extreme archive compression ratio ({ratio:.1f}:1) indicates potential zip bomb",
                        )
                    )

            has_traversal = False
            has_encrypted = False
            has_macro = False
            has_nested = False
            risky_members: List[str] = []
            double_ext_members: List[str] = []
            autorun_members: List[str] = []
            matched_bad_hash: Optional[str] = None
            matched_patterns: set[str] = set()
            total_bytes_read = 0

            for info in infos[: config.ARCHIVE_MAX_ENTRIES]:
                name = info.filename
                norm = name.replace("\\", "/")
                parts = [p for p in norm.split("/") if p]
                member_base = parts[-1] if parts else name
                member_lower = member_base.lower()
                member_ext = Path(member_base).suffix.lower()

                # Zip Slip / path traversal detection
                if (
                    norm.startswith("/")
                    or re.match(r"^[a-zA-Z]:/", norm)
                    or ".." in parts
                ):
                    has_traversal = True

                # Encrypted entry flag
                if info.flag_bits & 0x1:
                    has_encrypted = True

                # Office macro payloads (even when disguised inside .docx / .xlsx)
                norm_lower = norm.lower()
                if (
                    member_lower in {"vbaproject.bin", "vbadata.xml"}
                    or "/macrosheets/" in norm_lower
                    or member_lower.endswith(".vba")
                ):
                    has_macro = True

                if member_lower in config.AUTO_EXEC_FILENAMES:
                    autorun_members.append(member_base)

                if _has_double_extension(member_base):
                    double_ext_members.append(member_base)
                elif member_ext in config.EXECUTABLE_EXTENSIONS or member_ext in config.SCRIPT_EXTENSIONS:
                    risky_members.append(member_base)
                elif member_ext in nested_archive_exts:
                    has_nested = True

                # In-memory read-only scan of small unencrypted entries
                if (
                    not info.is_dir()
                    and not (info.flag_bits & 0x1)
                    and info.file_size <= config.ARCHIVE_MAX_MEMBER_READ_BYTES
                    and total_bytes_read + info.file_size <= config.ARCHIVE_MAX_TOTAL_READ_BYTES
                ):
                    try:
                        data = zf.read(info)
                        total_bytes_read += len(data)
                        member_hash = hashlib.sha256(data).hexdigest()
                        if member_hash in known_bad_hashes and not matched_bad_hash:
                            matched_bad_hash = f"{member_base} ({known_bad_hashes[member_hash]})"
                        if member_ext in config.SCRIPT_EXTENSIONS or member_ext in {".txt", ".xml", ".inf", ".ini", ".rels"}:
                            text = data.decode("latin-1", errors="ignore")
                            for pattern, category, weight, desc in COMPILED_PATTERNS:
                                if desc not in matched_patterns and pattern.search(text):
                                    matched_patterns.add(desc)
                                    findings.append(
                                        InspectionFinding(
                                            code=f"ARCHIVE_PATTERN_{category.upper()}",
                                            category=category,
                                            severity=_severity_from_weight(weight),
                                            weight=weight,
                                            message=f"Inside archive ({member_base}): {desc}",
                                        )
                                    )
                    except (RuntimeError, zipfile.BadZipFile, OSError):
                        continue

            if has_traversal:
                findings.append(
                    InspectionFinding(
                        code="ARCHIVE_PATH_TRAVERSAL",
                        category="Archive",
                        severity="critical",
                        weight=55,
                        message="Archive contains path-traversal entry (Zip Slip risk, e.g. '../')",
                    )
                )
            if has_macro:
                disguised = ext in {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"}
                findings.append(
                    InspectionFinding(
                        code="ARCHIVE_EMBEDDED_MACRO",
                        category="Macro",
                        severity="high" if disguised else "medium",
                        weight=40 if disguised else 25,
                        message=(
                            "Embedded VBA macro payload detected inside standard Office document"
                            if disguised
                            else "Archive contains embedded VBA macro payload (vbaProject.bin)"
                        ),
                    )
                )
            if has_encrypted:
                findings.append(
                    InspectionFinding(
                        code="ARCHIVE_ENCRYPTED_ENTRIES",
                        category="Evasion",
                        severity="medium",
                        weight=20,
                        message="Archive contains password-encrypted entries that bypass static content inspection",
                    )
                )
            if double_ext_members:
                sample_list = ", ".join(double_ext_members[:3])
                findings.append(
                    InspectionFinding(
                        code="ARCHIVE_DOUBLE_EXTENSION",
                        category="Masquerading",
                        severity="high",
                        weight=35,
                        message=f"Archive hides double-extension file(s): {sample_list}",
                    )
                )
            if autorun_members:
                findings.append(
                    InspectionFinding(
                        code="ARCHIVE_AUTORUN_MEMBER",
                        category="Persistence",
                        severity="high",
                        weight=30,
                        message=f"Archive contains autorun file(s): {', '.join(autorun_members[:3])}",
                    )
                )
            if risky_members:
                sample_list = ", ".join(risky_members[:4])
                findings.append(
                    InspectionFinding(
                        code="ARCHIVE_EMBEDDED_EXECUTABLE",
                        category="Archive",
                        severity="high" if any(Path(m).suffix.lower() in config.EXECUTABLE_EXTENSIONS for m in risky_members) else "medium",
                        weight=30 if any(Path(m).suffix.lower() in config.EXECUTABLE_EXTENSIONS for m in risky_members) else 18,
                        message=f"Archive contains executable/script file(s): {sample_list}",
                    )
                )
            if has_nested:
                findings.append(
                    InspectionFinding(
                        code="ARCHIVE_NESTED_ARCHIVE",
                        category="Evasion",
                        severity="low",
                        weight=12,
                        message="Archive contains nested archive(s) (possible evasion layering)",
                    )
                )
            if matched_bad_hash:
                findings.append(
                    InspectionFinding(
                        code="ARCHIVE_KNOWN_BAD_HASH",
                        category="KnownSignature",
                        severity="critical",
                        weight=90,
                        message=f"Archive member matches flagged hash: {matched_bad_hash}",
                    )
                )
    except zipfile.BadZipFile:
        findings.append(
            InspectionFinding(
                code="ARCHIVE_CORRUPT",
                category="Archive",
                severity="medium",
                weight=15,
                message="Archive header is malformed or corrupted",
            )
        )
    except OSError:
        pass

    return findings


def inspect_file(file_path: Path, root_dir: Path, known_bad_hashes: dict[str, str]) -> FileInspection:
    """Perform static deep inspection on a single file."""
    rel_path = str(file_path.relative_to(root_dir))
    filename = file_path.name
    lower_name = filename.lower()
    ext = file_path.suffix.lower()
    size_bytes = file_path.stat().st_size

    findings: List[InspectionFinding] = []
    sha256, md5 = compute_hashes(file_path)

    with file_path.open("rb") as fh:
        sample = fh.read(config.SAMPLE_READ_BYTES)

    entropy = compute_entropy(sample)
    magic_cat, magic_label = detect_magic_type(sample[:32])
    is_hidden = _is_hidden_file(file_path)
    double_ext = _has_double_extension(filename)
    is_autorun = lower_name in config.AUTO_EXEC_FILENAMES
    is_exec_or_script = (
        ext in config.EXECUTABLE_EXTENSIONS
        or ext in config.SCRIPT_EXTENSIONS
        or ext in config.MACRO_DOC_EXTENSIONS
        or magic_cat == "executable"
    )
    pe_info = parse_pe_summary(sample) if magic_cat == "executable" else None

    type_mismatch = False
    if magic_cat == "executable" and ext not in config.EXECUTABLE_EXTENSIONS:
        type_mismatch = True
        findings.append(
            InspectionFinding(
                code="MAGIC_MISMATCH_EXEC",
                category="Masquerading",
                severity="critical",
                weight=45,
                message=f"File has executable binary header ({magic_label}) disguised with '{ext or 'no'}' extension",
            )
        )
    elif magic_cat == "pdf" and ext not in {".pdf"}:
        type_mismatch = True
        findings.append(
            InspectionFinding(
                code="MAGIC_MISMATCH_PDF",
                category="Masquerading",
                severity="low",
                weight=10,
                message=f"PDF content detected under unexpected extension '{ext}'",
            )
        )

    # Safe in-memory archive inspection for ZIP / OOXML / JAR or any file with PK magic bytes
    if magic_cat == "zip_office" or ext in config.ARCHIVE_EXTENSIONS:
        findings.extend(inspect_zip_archive(file_path, ext, known_bad_hashes))

    # Known bad hash check (both static test hashes + historical infection DB hashes)
    if sha256 in known_bad_hashes:
        findings.append(
            InspectionFinding(
                code="KNOWN_MALICIOUS_HASH",
                category="KnownSignature",
                severity="critical",
                weight=90,
                message=f"SHA-256 matches flagged signature: {known_bad_hashes[sha256]}",
            )
        )

    if double_ext:
        findings.append(
            InspectionFinding(
                code="DOUBLE_EXTENSION",
                category="Masquerading",
                severity="high",
                weight=35,
                message=f"Suspicious double extension detected: {filename}",
            )
        )

    if is_autorun:
        findings.append(
            InspectionFinding(
                code="AUTORUN_FILE",
                category="Persistence",
                severity="high",
                weight=30,
                message=f"Auto-execution metadata file present: {filename}",
            )
        )

    if is_hidden and is_exec_or_script:
        findings.append(
            InspectionFinding(
                code="HIDDEN_EXECUTABLE",
                category="Evasion",
                severity="high",
                weight=25,
                message="Hidden executable or script detected on USB drive",
            )
        )

    if ext in config.EXECUTABLE_EXTENSIONS:
        findings.append(
            InspectionFinding(
                code="EXECUTABLE_FILE",
                category="Execution",
                severity="medium",
                weight=18,
                message=f"Executable binary file ({ext}) present on removable media",
            )
        )
    elif ext in config.SCRIPT_EXTENSIONS:
        findings.append(
            InspectionFinding(
                code="SCRIPT_FILE",
                category="Execution",
                severity="low",
                weight=12,
                message=f"Executable script file ({ext}) present on removable media",
            )
        )
    elif ext in config.MACRO_DOC_EXTENSIONS:
        findings.append(
            InspectionFinding(
                code="MACRO_DOCUMENT",
                category="Macro",
                severity="medium",
                weight=20,
                message=f"Macro-enabled Office document ({ext}) detected",
            )
        )

    if entropy >= config.HIGH_ENTROPY_THRESHOLD and size_bytes > 512:
        findings.append(
            InspectionFinding(
                code="HIGH_ENTROPY",
                category="Obfuscation",
                severity="high",
                weight=25,
                message=f"Very high entropy ({entropy}/8.0) suggests packed or encrypted payload",
            )
        )
    elif entropy >= config.MODERATE_ENTROPY_THRESHOLD and is_exec_or_script and size_bytes > 256:
        findings.append(
            InspectionFinding(
                code="MODERATE_ENTROPY",
                category="Obfuscation",
                severity="low",
                weight=10,
                message=f"Elevated entropy ({entropy}/8.0) in executable/script file",
            )
        )

    # Scan decoded ASCII/UTF-8 text sample for suspicious indicators (read-only!)
    text_sample = sample.decode("latin-1", errors="ignore")
    for pattern, category, weight, desc in COMPILED_PATTERNS:
        if pattern.search(text_sample):
            findings.append(
                InspectionFinding(
                    code=f"PATTERN_{category.upper()}",
                    category=category,
                    severity=_severity_from_weight(weight),
                    weight=weight,
                    message=desc,
                )
            )

    return FileInspection(
        relative_path=rel_path,
        absolute_path=str(file_path),
        filename=filename,
        extension=ext,
        size_bytes=size_bytes,
        sha256=sha256,
        md5=md5,
        entropy=entropy,
        detected_type=magic_label,
        is_hidden=is_hidden,
        has_double_extension=double_ext,
        is_autorun=is_autorun,
        is_executable_or_script=is_exec_or_script,
        type_mismatch=type_mismatch,
        pe_info=pe_info,
        findings=findings,
    )


def inspect_directory(root_dir: Path, known_bad_hashes: dict[str, str]) -> tuple[List[FileInspection], bool]:
    """Recursively inspect files in root_dir up to config limits. Returns (results, truncated)."""
    inspections: List[FileInspection] = []
    truncated = False

    for current_root, _, files in os.walk(root_dir):
        for name in sorted(files):
            if len(inspections) >= config.MAX_FILES_PER_SCAN:
                truncated = True
                return inspections, truncated

            file_path = Path(current_root) / name
            try:
                size = file_path.stat().st_size
                if size > config.MAX_FILE_SIZE_BYTES:
                    continue
                inspections.append(inspect_file(file_path, root_dir, known_bad_hashes))
            except OSError:
                continue

    return inspections, truncated
