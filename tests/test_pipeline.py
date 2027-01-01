"""Automated verification suite for the USB Malware Container System."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sample_usb_generator import generate_demo_usbs
from usb_container.database import Database
from usb_container.pipeline import run_container_scan


class TestUSBMalwareContainer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.db = Database(self.tmp_path / "test.db")
        self.demo_paths = generate_demo_usbs(self.tmp_path / "demo_usbs")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_clean_drive_is_allowed(self) -> None:
        report = run_container_scan(self.demo_paths["clean_drive"], self.db, label="Clean Test")
        self.assertEqual(report["policy"]["action"], "ALLOW")
        self.assertLessEqual(report["behavior"]["device_risk_score"], 24)
        self.assertEqual(report["behavior"]["malicious_files"], 0)

    def test_suspicious_drive_is_read_only(self) -> None:
        report = run_container_scan(self.demo_paths["suspicious_drive"], self.db, label="Suspicious Test")
        self.assertEqual(report["policy"]["action"], "READ_ONLY")
        self.assertGreater(report["behavior"]["device_risk_score"], 24)

    def test_infected_drive_is_blocked_and_tracked(self) -> None:
        report = run_container_scan(self.demo_paths["infected_drive"], self.db, label="Infected Test")
        self.assertEqual(report["policy"]["action"], "BLOCK")
        self.assertGreaterEqual(report["behavior"]["malicious_files"], 1)

        infections = self.db.list_infections()
        self.assertGreaterEqual(len(infections), 1)

        # Ensure repeat scan increments infection tracking count
        run_container_scan(self.demo_paths["infected_drive"], self.db, label="Infected Test Repeat")
        infections_after = self.db.list_infections()
        self.assertTrue(any(i["seen_count"] >= 2 for i in infections_after))

    def test_dashboard_stats_and_detail(self) -> None:
        r = run_container_scan(self.demo_paths["clean_drive"], self.db)
        stats = self.db.get_dashboard_stats()
        self.assertEqual(stats["total_scans"], 1)
        self.assertEqual(stats["allowed"], 1)

        detail = self.db.get_scan_detail(r["scan_id"])
        self.assertIsNotNone(detail)
        self.assertEqual(detail["scan_id"], r["scan_id"])

    def test_archive_inspection_detects_macro_and_traversal(self) -> None:
        report = run_container_scan(self.demo_paths["infected_drive"], self.db, label="Archive Test")
        docx = next(
            (f for f in report["behavior"]["file_assessments"] if f["filename"] == "project_docs.docx"),
            None,
        )
        self.assertIsNotNone(docx)
        codes = {finding["code"] for finding in docx["findings"]}
        self.assertIn("ARCHIVE_PATH_TRAVERSAL", codes)
        self.assertIn("ARCHIVE_EMBEDDED_MACRO", codes)
        self.assertGreaterEqual(docx["risk_score"], 60)


if __name__ == "__main__":
    unittest.main()
