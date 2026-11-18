"""Evidence artifact loader and SHA256 integrity verifier."""
import hashlib
import json
import os
from typing import Dict, Any, Tuple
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
