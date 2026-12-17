"""Evidence artifact loader and SHA256 integrity verifier."""
import hashlib
import json
import os
from typing import Dict, Any, Optional, Tuple
from evidencegrc.core.models import EvidenceArtifact


def compute_sha256(file_path: str) -> str:
    """Computes SHA256 hash of a file."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_detfuzz_suite(suite_path: str) -> Tuple[bool, str, Dict[str, Any]]:
    """
    Verifies that a DetFuzz suite report is valid JSON, adheres to schema expectations,
    and returns its verification status and data.
    """
    if not os.path.isfile(suite_path):
        return False, f"File not found: {suite_path}", {}

    actual_hash = compute_sha256(suite_path)
    try:
        with open(suite_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        return False, f"Invalid JSON in DetFuzz report: {e}", {}

    # Check key contract fields
    required_keys = ["schema_version", "suite_id", "suite_status", "cases"]
    for k in required_keys:
        if k not in data:
            return False, f"Missing required contract field '{k}' in DetFuzz report", {}

    return True, actual_hash, data


def verify_signalbudget_artifact(artifact_path: str) -> Tuple[bool, str, Dict[str, Any]]:
    """
    Verifies SignalBudget Pareto or Tradeoff JSON artifact integrity.
    """
    if not os.path.isfile(artifact_path):
        return False, f"File not found: {artifact_path}", {}

    actual_hash = compute_sha256(artifact_path)
    try:
        with open(artifact_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        return False, f"Invalid JSON in SignalBudget artifact: {e}", {}

    return True, actual_hash, data


def verify_evidence_manifest(
    manifest_path: str,
    evidence_root: Optional[str] = None,
    suite_data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Re-verify a DetFuzz evidence manifest file by file.

    For every manifest entry the evidence file is located under ``evidence_root``
    (or the manifest's own ``root``), its SHA-256 and size are recomputed, and
    any mismatch fails verification. When ``suite_data`` is given, the manifest
    embedded in the suite report must also match the manifest file exactly, so
    a swapped or edited manifest is caught even when the raw evidence directory
    is not available.

    Returns a result dict with ``status`` set to:
      - ``VERIFIED``    every listed file present and hash/size match
      - ``UNVERIFIED``  manifest well-formed and consistent, but evidence files
                        not available locally, so hashes could not be recomputed
      - ``FAILED``      malformed manifest, inconsistency, or any mismatch
    """
    result: Dict[str, Any] = {
        "status": "FAILED", "manifest_path": manifest_path, "total": 0,
        "verified": 0, "missing": [], "mismatched": [], "errors": [],
    }
    if not os.path.isfile(manifest_path):
        result["errors"].append(f"Manifest not found: {manifest_path}")
        return result
    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except Exception as e:
        result["errors"].append(f"Invalid JSON in manifest: {e}")
        return result

    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        result["errors"].append("Manifest has no 'files' list")
        return result
    result["total"] = len(files)
    result["manifest_sha256"] = compute_sha256(manifest_path)

    if suite_data is not None and "evidence_manifest" in suite_data:
        if suite_data["evidence_manifest"] != manifest:
            result["errors"].append("Manifest file does not match the manifest embedded in the suite report")
            return result

    root = evidence_root or manifest.get("root") or ""
    for entry in files:
        rel = entry.get("path")
        expected = str(entry.get("sha256", "")).lower()
        if not rel or len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            result["errors"].append(f"Malformed manifest entry: {entry}")
            continue
        candidate = os.path.join(root, *rel.replace("\\", "/").split("/")) if root else ""
        if not candidate or not os.path.isfile(candidate):
            result["missing"].append(rel)
            continue
        actual = compute_sha256(candidate)
        size = entry.get("size_bytes")
        if actual != expected or (size is not None and os.path.getsize(candidate) != size):
            result["mismatched"].append(rel)
            continue
        result["verified"] += 1

    if result["errors"] or result["mismatched"]:
        result["status"] = "FAILED"
    elif result["verified"] == result["total"]:
        result["status"] = "VERIFIED"
    else:
        result["status"] = "UNVERIFIED"
    return result
