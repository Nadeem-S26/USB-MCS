"""USB device discovery and metadata extraction (Windows-native + folder mode)."""

from __future__ import annotations

import ctypes
import hashlib
import os
import shutil
import string
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Optional

DRIVE_REMOVABLE = 2


@dataclass
class USBDevice:
    device_id: str
    path: str
    label: str
    serial: str
    filesystem: str
    total_bytes: int
    free_bytes: int
    is_physical: bool = True

    def to_dict(self) -> dict:
        return asdict(self)


def _get_windows_volume_info(root_path: str) -> tuple[str, str, str]:
    """Return (label, serial_hex, filesystem) using Win32 GetVolumeInformationW."""
    if os.name != "nt":
        return ("Removable Drive", "UNKNOWN", "UNKNOWN")

    kernel32 = ctypes.windll.kernel32
    volume_name = ctypes.create_unicode_buffer(261)
    fs_name = ctypes.create_unicode_buffer(261)
    serial_number = ctypes.c_uint32(0)
    max_component_len = ctypes.c_uint32(0)
    fs_flags = ctypes.c_uint32(0)

    ok = kernel32.GetVolumeInformationW(
        ctypes.c_wchar_p(root_path),
        volume_name,
        ctypes.sizeof(volume_name),
        ctypes.byref(serial_number),
        ctypes.byref(max_component_len),
        ctypes.byref(fs_flags),
        fs_name,
        ctypes.sizeof(fs_name),
    )
    if not ok:
        return ("USB Drive", "UNREADABLE", "UNKNOWN")

    label = volume_name.value or "USB Drive"
    serial_hex = f"{serial_number.value:08X}"
    filesystem = fs_name.value or "UNKNOWN"
    return (label, serial_hex, filesystem)


def list_connected_usb_drives() -> List[USBDevice]:
    """List currently attached physical removable USB drives on Windows."""
    devices: List[USBDevice] = []
    if os.name != "nt":
        return devices

    kernel32 = ctypes.windll.kernel32
    bitmask = kernel32.GetLogicalDrives()

    for idx, letter in enumerate(string.ascii_uppercase):
        if not (bitmask & (1 << idx)):
            continue
        root = f"{letter}:\\"
        drive_type = kernel32.GetDriveTypeW(ctypes.c_wchar_p(root))
        if drive_type != DRIVE_REMOVABLE:
            continue

        label, serial_hex, filesystem = _get_windows_volume_info(root)
        try:
            usage = shutil.disk_usage(root)
            total_b, free_b = usage.total, usage.free
        except OSError:
            total_b, free_b = 0, 0

        device_id = f"USB-{letter}-{serial_hex}"
        devices.append(
            USBDevice(
                device_id=device_id,
                path=root,
                label=label,
                serial=serial_hex,
                filesystem=filesystem,
                total_bytes=total_b,
                free_bytes=free_b,
                is_physical=True,
            )
        )
    return devices


def describe_target_path(target_path: str | Path, label: Optional[str] = None) -> USBDevice:
    """Create a USBDevice descriptor for either a real USB drive or a local test folder."""
    path = Path(target_path).resolve()
    if not path.exists() or not path.is_dir():
        raise FileNotFoundError(f"Target path does not exist or is not a directory: {path}")

    # Check if this matches a connected physical USB drive
    for dev in list_connected_usb_drives():
        if Path(dev.path).resolve() == path:
            if label:
                dev.label = label
            return dev

    # Otherwise represent it as a virtual/simulated USB container target
    try:
        usage = shutil.disk_usage(path)
        total_b, free_b = usage.total, usage.free
    except OSError:
        total_b, free_b = 0, 0

    stable_serial = hashlib.sha1(str(path).encode("utf-8")).hexdigest()[:8].upper()
    return USBDevice(
        device_id=f"SIM-{stable_serial}",
        path=str(path),
        label=label or path.name,
        serial=f"SIM-{stable_serial}",
        filesystem="VIRTUAL-USB",
        total_bytes=total_b,
        free_bytes=free_b,
        is_physical=False,
    )
