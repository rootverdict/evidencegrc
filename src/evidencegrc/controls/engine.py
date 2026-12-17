"""Compliance control mapping engine (SOC 2, ISO 27001, NIST CSF)."""
from typing import List, Dict, Any, Optional
from evidencegrc.core.models import (
    ControlMapping,
    ControlStatus,
    FrameworkType,
    ComplianceReport,
    EvidenceArtifact,
)
from datetime import datetime, timezone
import uuid


STANDARD_CONTROLS = [
    # SOC 2 Type II
    ControlMapping(
        control_id="SOC2-CC7.1",
        framework=FrameworkType.SOC2,
        title="Vulnerability & Detection Monitoring",
        description="The entity uses detection and monitoring procedures to identify changes to configurations and anomalous activity.",
        required_evidence_sources=["detfuzz", "signalbudget"]
    ),
    ControlMapping(
        control_id="SOC2-CC7.2",
        framework=FrameworkType.SOC2,
        title="System Operations & Telemetry Monitoring",
        description="The entity monitors system components and operation for anomalies that indicative of malicious acts or vulnerabilities.",
        required_evidence_sources=["signalbudget"]
    ),
    # ISO 27001:2022
    ControlMapping(
        control_id="ISO-A.8.16",
        framework=FrameworkType.ISO27001,
        title="Monitoring Activities",
        description="Networks, systems and applications shall be monitored for abnormal behaviour and appropriate actions taken to evaluate potential information security incidents.",
        required_evidence_sources=["detfuzz", "signalbudget"]
    ),
    # NIST CSF 2.0
    ControlMapping(
        control_id="NIST-DE.CM-01",
        framework=FrameworkType.NIST_CSF,
        title="Networks and Environments Monitored",
        description="Networks and computing environments are monitored to detect potential cybersecurity events and malicious activities.",
        required_evidence_sources=["signalbudget"]
    ),
    ControlMapping(
        control_id="NIST-DE.CM-03",
        framework=FrameworkType.NIST_CSF,
        title="Personnel & Activity Monitored",
        description="Host, endpoint, and user activities are monitored to detect potential adverse cybersecurity events.",
        required_evidence_sources=["detfuzz", "signalbudget"]
    )
]


def evaluate_controls(
    detfuzz_data: Dict[str, Any],
    detfuzz_hash: str,
    signalbudget_data: Dict[str, Any],
    sb_hash: str,
    detfuzz_file: str,
    sb_file: str,
    manifest_result: Optional[Dict[str, Any]] = None,
) -> ComplianceReport:
    """
    Evaluates evidence against standard compliance controls and assigns deterministic statuses.
    """
    verified_artifacts = [
        EvidenceArtifact(
            artifact_id=detfuzz_data.get("suite_id", "unknown-suite"),
            source_project="detfuzz",
            artifact_type="detfuzz-suite-report-1.0",
            file_path=detfuzz_file,
            sha256=detfuzz_hash,
            verified=True,
            summary={
                "suite_status": detfuzz_data.get("suite_status"),
                "total_cases": len(detfuzz_data.get("cases", [])),
                "bypasses": sum(1 for c in detfuzz_data.get("cases", []) if c.get("classification") == "VALID_BYPASS"),
                "manifest_status": (manifest_result or {}).get("status", "NOT_CHECKED"),
                "manifest_files_verified": (manifest_result or {}).get("verified", 0),
                "manifest_files_total": (manifest_result or {}).get("total", 0),
            }
        ),
        EvidenceArtifact(
            artifact_id="signalbudget-run",
            source_project="signalbudget",
            artifact_type="pareto-analysis",
            file_path=sb_file,
            sha256=sb_hash,
            verified=True,
            summary={
                "pricing_status": signalbudget_data.get("pricing_status", "UNKNOWN"),
                "non_dominated_count": len(signalbudget_data.get("non_dominated", []))
            }
        )
    ]

    # Evaluate cases in detfuzz
    detfuzz_cases = detfuzz_data.get("cases", [])
    valid_bypasses = [c for c in detfuzz_cases if c.get("classification") == "VALID_BYPASS"]
    detected_cases = [c for c in detfuzz_cases if c.get("classification") == "DETECTED"]

    # Evaluate telemetry pricing / frontier in SignalBudget
    pricing_fresh = signalbudget_data.get("pricing_status") == "PRICING_FRESH"

    evaluated_controls: List[ControlMapping] = []
    overall_status = ControlStatus.COMPLIANT

    for ctrl_tmpl in STANDARD_CONTROLS:
        ctrl = ControlMapping(
            control_id=ctrl_tmpl.control_id,
            framework=ctrl_tmpl.framework,
            title=ctrl_tmpl.title,
            description=ctrl_tmpl.description,
            required_evidence_sources=list(ctrl_tmpl.required_evidence_sources),
            evidence_citations=[
                f"DetFuzz Suite ID: {detfuzz_data.get('suite_id')} (SHA256: {detfuzz_hash[:12]}...)",
                f"SignalBudget Run Artifact (SHA256: {sb_hash[:12]}...)"
            ] + ([
                f"DetFuzz Evidence Manifest: {manifest_result['status']} "
                f"({manifest_result['verified']}/{manifest_result['total']} files re-hashed, "
                f"manifest SHA256: {manifest_result.get('manifest_sha256', '')[:12]}...)"
            ] if manifest_result else [])
        )

        if "detfuzz" in ctrl.required_evidence_sources:
            if valid_bypasses:
                ctrl.status = ControlStatus.AT_RISK
                ctrl.status_reason = (
                    f"DetFuzz empirical resilience run identified {len(valid_bypasses)} VALID_BYPASS finding(s) "
                    f"in active detection rule. Case IDs: {', '.join(c.get('case_id', '') for c in valid_bypasses)}."
                )
                ctrl.remediation_notes = "Hardening required for PowerShell obfuscation evasion techniques."
                overall_status = ControlStatus.AT_RISK
            elif detected_cases:
                ctrl.status = ControlStatus.COMPLIANT
                ctrl.status_reason = f"All tested mutations ({len(detected_cases)}) were deterministically DETECTED with valid telemetry."
            else:
                ctrl.status = ControlStatus.UNVERIFIED
                ctrl.status_reason = "No valid detection test cases found in DetFuzz report."
        else:
            # Signalbudget only
            if pricing_fresh:
                ctrl.status = ControlStatus.COMPLIANT
                ctrl.status_reason = "Telemetry sources mapped on Pareto frontier with verified fresh pricing contracts."
            else:
                ctrl.status = ControlStatus.INSUFFICIENT_TELEMETRY
                ctrl.status_reason = "Telemetry pricing catalog is stale or unverified."

        evaluated_controls.append(ctrl)

    return ComplianceReport(
        assessment_id=str(uuid.uuid4()),
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        frameworks_evaluated=[FrameworkType.SOC2, FrameworkType.ISO27001, FrameworkType.NIST_CSF],
        controls=evaluated_controls,
        verified_artifacts=verified_artifacts,
        overall_status=overall_status
    )
