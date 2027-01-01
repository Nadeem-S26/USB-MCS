"""Central configuration for the USB Malware Container System."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "usb_container.db"
QUARANTINE_DIR = DATA_DIR / "quarantine"
SANDBOX_ROOT = DATA_DIR / "sandbox_staging"
DEMO_USB_DIR = BASE_DIR / "demo_usbs"

# Ensure runtime directories exist
for _dir in (DATA_DIR, QUARANTINE_DIR, SANDBOX_ROOT):
    _dir.mkdir(parents=True, exist_ok=True)

# Inspection limits
MAX_FILES_PER_SCAN = 250
MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB per file inspection cap
SAMPLE_READ_BYTES = 512 * 1024          # Read first 512 KB for strings/entropy

# Entropy thresholds (Shannon entropy 0.0 - 8.0)
HIGH_ENTROPY_THRESHOLD = 7.2
MODERATE_ENTROPY_THRESHOLD = 6.5

# Policy decision thresholds (device risk score 0 - 100)
POLICY_ALLOW_MAX = 24       # 0 - 24   -> ALLOW
POLICY_READONLY_MAX = 59    # 25 - 59  -> READ_ONLY
                            # 60 - 100 -> BLOCK

# High-risk / executable / script extensions
EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".msi", ".drv",
}
SCRIPT_EXTENSIONS = {
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".hta", ".py", ".sh", ".jar",
}
MACRO_DOC_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm", ".dotm", ".xltm",
}
DOCUMENT_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".csv",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".wav",
}
AUTO_EXEC_FILENAMES = {
    "autorun.inf", "desktop.ini",
}

# Benign-labelled test signatures (inert markers only, NOT real malware)
TEST_BAD_HASHES = {
    # SHA-256 of the harmless EICAR test string is well-known and safe to list as a detection marker
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Standard-Antivirus-Test-File",
}

# Docker sandbox mode (optional; defaults to safe local staging sandbox)
ENABLE_DOCKER_SANDBOX = True
DOCKER_SANDBOX_IMAGE = "python:3.12-alpine"
DOCKER_TIMEOUT_SECONDS = 15

# Auto USB plug-in detection settings
USB_POLL_INTERVAL_SECONDS = 2.0
AUTO_SCAN_ON_INSERT = True

# Safe in-memory archive inspection limits (ZIP / OOXML / JAR)
ARCHIVE_EXTENSIONS = {
    ".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm",
    ".dotm", ".xltm", ".jar", ".apk", ".odt", ".ods", ".odp",
}
ARCHIVE_MAX_ENTRIES = 500
ARCHIVE_MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB safety cap
ARCHIVE_MAX_RATIO = 100.0                           # Flag zip-bomb compression ratio
ARCHIVE_MAX_MEMBER_READ_BYTES = 256 * 1024          # Read at most 256 KB per entry
ARCHIVE_MAX_TOTAL_READ_BYTES = 2 * 1024 * 1024      # Read at most 2 MB total per archive
