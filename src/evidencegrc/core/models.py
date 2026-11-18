"""Core data models for EvidenceGRC."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Any


class ControlStatus(str, Enum):
    COMPLIANT = "COMPLIANT"
    AT_RISK = "AT_RISK"
    INSUFFICIENT_TELEMETRY = "INSUFFICIENT_TELEMETRY"
    UNVERIFIED = "UNVERIFIED"


class FrameworkType(str, Enum):
    SOC2 = "SOC2_TYPE_II"
    ISO27001 = "ISO_27001_2022"
    NIST_CSF = "NIST_CSF_2_0"


@dataclass
class EvidenceArtifact:
    artifact_id: str
    source_project: str  # "detfuzz" or "signalbudget"
    artifact_type: str
    file_path: str
    sha256: str
    verified: bool
    summary: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ControlMapping:
    control_id: str
    framework: FrameworkType
    title: str
    description: str
    required_evidence_sources: List[str]
    status: ControlStatus = ControlStatus.UNVERIFIED
    status_reason: str = ""
    evidence_citations: List[str] = field(default_factory=list)
    remediation_notes: Optional[str] = None


@dataclass
class ComplianceReport:
    assessment_id: str
    timestamp_utc: str
    frameworks_evaluated: List[FrameworkType]
    controls: List[ControlMapping]
    verified_artifacts: List[EvidenceArtifact]
    overall_status: ControlStatus
