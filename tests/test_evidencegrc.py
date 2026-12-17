"""Unit tests for EvidenceGRC."""
import hashlib
import json
import os
import tempfile
import unittest
from evidencegrc.core.verifier import (
    compute_sha256,
    verify_detfuzz_suite,
    verify_evidence_manifest,
    verify_signalbudget_artifact,
)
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


    def test_bypass_count_in_artifact_summary(self):
        _, d_hash, d_data = verify_detfuzz_suite(self.detfuzz_file)
        _, s_hash, s_data = verify_signalbudget_artifact(self.sb_file)
        report = evaluate_controls(d_data, d_hash, s_data, s_hash, self.detfuzz_file, self.sb_file)
        detfuzz_artifact = next(a for a in report.verified_artifacts if a.source_project == "detfuzz")
        self.assertEqual(detfuzz_artifact.summary["bypasses"], 1)

    def test_sample_manifest_consistent_but_unverified_without_evidence(self):
        _, _, d_data = verify_detfuzz_suite(self.detfuzz_file)
        manifest = os.path.join(os.path.dirname(self.detfuzz_file), "evidence-manifest.json")
        result = verify_evidence_manifest(manifest, None, d_data)
        self.assertEqual(result["status"], "UNVERIFIED")
        self.assertEqual(result["total"], 63)
        self.assertEqual(result["errors"], [])

    def _make_manifest(self, tmp):
        evidence = os.path.join(tmp, "evidence")
        os.makedirs(os.path.join(evidence, "B0"))
        data = b'{"result": "DETECTED"}'
        with open(os.path.join(evidence, "B0", "detection-result.json"), "wb") as f:
            f.write(data)
        manifest = {"root": evidence, "files": [{
            "path": "B0/detection-result.json",
            "sha256": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data),
        }]}
        manifest_path = os.path.join(tmp, "evidence-manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f)
        return evidence, manifest, manifest_path

    def test_manifest_verified_and_tamper_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence, manifest, manifest_path = self._make_manifest(tmp)
            ok = verify_evidence_manifest(manifest_path, evidence, {"evidence_manifest": manifest})
            self.assertEqual(ok["status"], "VERIFIED")
            self.assertEqual(ok["verified"], 1)

            with open(os.path.join(evidence, "B0", "detection-result.json"), "wb") as f:
                f.write(b'{"result": "MISSED"}')
            tampered = verify_evidence_manifest(manifest_path, evidence)
            self.assertEqual(tampered["status"], "FAILED")
            self.assertEqual(tampered["mismatched"], ["B0/detection-result.json"])

    def test_manifest_mismatch_with_suite_report_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence, manifest, manifest_path = self._make_manifest(tmp)
            altered = json.loads(json.dumps(manifest))
            altered["files"][0]["sha256"] = "0" * 64
            result = verify_evidence_manifest(manifest_path, evidence, {"evidence_manifest": altered})
            self.assertEqual(result["status"], "FAILED")
            self.assertTrue(result["errors"])

if __name__ == "__main__":
    unittest.main()
