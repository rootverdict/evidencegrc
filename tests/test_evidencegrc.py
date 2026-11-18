"""Unit tests for EvidenceGRC."""
import unittest
import os
import json
from evidencegrc.core.verifier import verify_detfuzz_suite, verify_signalbudget_artifact, compute_sha256
from evidencegrc.controls.engine import evaluate_controls
from evidencegrc.core.models import ControlStatus, FrameworkType


class TestEvidenceGRC(unittest.TestCase):

    def setUp(self):
        self.evidence_dir = "D:/Projects/evidencegrc/sample_evidence"
        self.detfuzz_file = os.path.join(
            self.evidence_dir,
            "4ddc2989-4c84-49fe-801e-996c67a5702f/reports/suite-report.json"
        )
        self.sb_file = os.path.join(self.evidence_dir, "pareto-analysis.json")
        self.tradeoff_file = os.path.join(self.evidence_dir, "tradeoff-explanations.json")

    def test_detfuzz_verification(self):
        ok, sha256_hash, data = verify_detfuzz_suite(self.detfuzz_file)
        self.assertTrue(ok)
        self.assertEqual(len(sha256_hash), 64)
        self.assertEqual(data.get("suite_id"), "4ddc2989-4c84-49fe-801e-996c67a5702f")
        self.assertEqual(data.get("suite_status"), "COMPLETED")

    def test_signalbudget_verification(self):
        ok, sha256_hash, data = verify_signalbudget_artifact(self.sb_file)
        self.assertTrue(ok)
        self.assertEqual(len(sha256_hash), 64)
        self.assertEqual(data.get("pricing_status"), "PRICING_FRESH")

    def test_compliance_engine_evaluation(self):
        ok_d, d_hash, d_data = verify_detfuzz_suite(self.detfuzz_file)
        ok_s, s_hash, s_data = verify_signalbudget_artifact(self.sb_file)
        self.assertTrue(ok_d and ok_s)

        report = evaluate_controls(d_data, d_hash, s_data, s_hash, self.detfuzz_file, self.sb_file)
        self.assertEqual(report.overall_status, ControlStatus.AT_RISK)
        
        # Verify SOC2 controls mapped
        soc2_controls = [c for c in report.controls if c.framework == FrameworkType.SOC2]
        self.assertEqual(len(soc2_controls), 2)
        
        # CC7.1 should be AT_RISK because M1 was a VALID_BYPASS
        cc71 = next(c for c in soc2_controls if c.control_id == "SOC2-CC7.1")
        self.assertEqual(cc71.status, ControlStatus.AT_RISK)
        self.assertIn("M1", cc71.status_reason)

        # CC7.2 should be COMPLIANT because telemetry is verified & PRICING_FRESH
        cc72 = next(c for c in soc2_controls if c.control_id == "SOC2-CC7.2")
        self.assertEqual(cc72.status, ControlStatus.COMPLIANT)


if __name__ == "__main__":
    unittest.main()
