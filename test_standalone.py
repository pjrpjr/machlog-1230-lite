"""Standalone adversarial unit tests for machlog-1230-lite (zero sovereign_core imports)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import machlog_1230_lite as ml


class MachLog1230LiteTests(unittest.TestCase):
    def test_zero_sovereign_core_imports_and_zero_cdn_docs(self) -> None:
        src = (HERE / "machlog_1230_lite.py").read_text(encoding="utf-8")
        self.assertNotIn("import sovereign_core", src)
        self.assertNotIn("from sovereign_core", src)
        html_doc = (HERE / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("cdn.jsdelivr", html_doc)
        self.assertNotIn("unpkg.com", html_doc)
        self.assertNotIn("fonts.googleapis", html_doc)

    def test_multi_brand_pass_and_art18_trigger(self) -> None:
        with open(HERE / "examples" / "line_pass_sat_ear.json", "r", encoding="utf-8") as fh:
            pkg = json.load(fh)
        with open(HERE / "examples" / "fat_baseline_snapshot.json", "r", encoding="utf-8") as fh:
            base = json.load(fh)
        with open(HERE / "examples" / "sbom_cyclonedx_1_6.json", "r", encoding="utf-8") as fh:
            sbom = json.load(fh)
        with open(HERE / "examples" / "vex_openvex_clean.json", "r", encoding="utf-8") as fh:
            vex = json.load(fh)

        exports = [
            HERE / "examples" / "siemens_tia_fat.xml",
            HERE / "examples" / "beckhoff_twinsafe_fat.xml",
            HERE / "examples" / "pilz_pnoz_fat.xml",
        ]
        ok_rep = ml.audit_machinery_line(
            pkg, export_sources=exports, baseline_snapshot=base, sbom_data=sbom, vex_data=vex
        )
        self.assertTrue(ok_rep["release_pass"], ok_rep["blockers"])
        self.assertEqual(ok_rep["exit_code"], 0)
        self.assertEqual(ok_rep["diff"]["baseline_diff_status"], "IDENTICAL")
        self.assertEqual(len(ok_rep["snapshot"]["vendor_safety_signatures"]), 3)

        # Unauthorized Siemens TIA modification -> Art. 18 trigger
        tampered_exports = [
            HERE / "examples" / "siemens_tia_art18_tampered.xml",
            HERE / "examples" / "beckhoff_twinsafe_fat.xml",
            HERE / "examples" / "pilz_pnoz_fat.xml",
        ]
        fail_rep = ml.audit_machinery_line(
            pkg, export_sources=tampered_exports, baseline_snapshot=base, sbom_data=sbom, vex_data=vex
        )
        self.assertFalse(fail_rep["release_pass"])
        self.assertEqual(fail_rep["exit_code"], 2)
        self.assertEqual(fail_rep["verdict"], "ART18_LIABILITY_SHIFT_HOLD")
        self.assertTrue(fail_rep["diff"]["art18_triggered"])
        self.assertEqual(fail_rep["diff"]["baseline_diff_status"], "UNAUTHORIZED_DRIFT_ART18_TRIGGER")

    def test_invalid_openvex_waiver_blocked(self) -> None:
        with open(HERE / "examples" / "line_pass_sat_ear.json", "r", encoding="utf-8") as fh:
            pkg = json.load(fh)
        with open(HERE / "examples" / "sbom_cyclonedx_1_6.json", "r", encoding="utf-8") as fh:
            sbom = json.load(fh)
        with open(HERE / "examples" / "vex_openvex_missing_justif.json", "r", encoding="utf-8") as fh:
            bad_vex = json.load(fh)

        rep = ml.audit_machinery_line(
            pkg,
            export_sources=[HERE / "examples" / "siemens_tia_fat.xml"],
            sbom_data=sbom,
            vex_data=bad_vex,
            enforce_cra=True,
        )
        self.assertFalse(rep["release_pass"])
        self.assertEqual(rep["cve_triage"]["unaddressed_high_crit_cve_cnt"], 2)
        self.assertEqual(len(rep["cve_triage"]["invalid_vex_waivers"]), 1)

    def test_cli_exit_codes(self) -> None:
        common = [
            sys.executable,
            str(HERE / "machlog_1230_lite.py"),
            "--package",
            str(HERE / "examples" / "line_pass_sat_ear.json"),
            "--export",
            str(HERE / "examples" / "beckhoff_twinsafe_fat.xml"),
            "--export",
            str(HERE / "examples" / "pilz_pnoz_fat.xml"),
            "--baseline",
            str(HERE / "examples" / "fat_baseline_snapshot.json"),
            "--sbom",
            str(HERE / "examples" / "sbom_cyclonedx_1_6.json"),
            "--vex",
            str(HERE / "examples" / "vex_openvex_clean.json"),
            "--format",
            "json",
        ]
        p_ok = subprocess.run(
            common + ["--export", str(HERE / "examples" / "siemens_tia_fat.xml")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)

        p_fail = subprocess.run(
            common + ["--export", str(HERE / "examples" / "siemens_tia_art18_tampered.xml")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_fail.returncode, 2)


if __name__ == "__main__":
    unittest.main()
