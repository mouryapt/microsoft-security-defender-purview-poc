"""
Compliance Control Framework — ISO 27001 / SOC 2 / GDPR / NIS2

Models compliance control assessment across four regulatory frameworks.
Tracks control implementation status, evidence collection, and audit readiness.
Mirrors compliance mapping work for ISO 27001 surveillance and SOC 2 evidence cycles.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class ComplianceFramework(Enum):
    ISO_27001 = "ISO 27001"
    SOC_2 = "SOC 2"
    GDPR = "GDPR"
    NIS2 = "NIS2"


class ControlDomain(Enum):
    ACCESS_CONTROL = "Access Control"
    CRYPTOGRAPHY = "Cryptography"
    INCIDENT_MANAGEMENT = "Incident Management"
    VULNERABILITY_MANAGEMENT = "Vulnerability Management"
    DATA_PROTECTION = "Data Protection"
    NETWORK_SECURITY = "Network Security"
    IDENTITY_MANAGEMENT = "Identity Management"
    LOGGING_MONITORING = "Logging & Monitoring"
    RISK_MANAGEMENT = "Risk Management"
    SUPPLIER_SECURITY = "Supplier Security"


class ControlStatus(Enum):
    NOT_IMPLEMENTED = "Not Implemented"
    PARTIALLY_IMPLEMENTED = "Partially Implemented"
    IMPLEMENTED = "Implemented"
    EVIDENCED = "Evidenced"  # Implemented + evidence collected


class EvidenceType(Enum):
    SCREENSHOT = "Screenshot"
    CONFIG_EXPORT = "ConfigExport"
    AUDIT_LOG = "AuditLog"
    POLICY_DOCUMENT = "PolicyDocument"
    TEST_RESULT = "TestResult"
    INTERVIEW_NOTE = "InterviewNote"


@dataclass
class EvidenceArtifact:
    """Collected evidence for a compliance control."""

    artifact_id: str
    evidence_type: EvidenceType
    description: str
    collected_by: str
    collection_date: str  # ISO 8601


@dataclass
class ComplianceControl:
    """A single compliance control across one or more frameworks."""

    control_id: str
    display_name: str
    domain: ControlDomain
    frameworks: list[ComplianceFramework]
    description: str = ""
    status: ControlStatus = ControlStatus.NOT_IMPLEMENTED
    evidence: list[EvidenceArtifact] = field(default_factory=list)
    owner: Optional[str] = None
    notes: str = ""
    is_critical: bool = False

    @property
    def is_audit_ready(self) -> bool:
        return self.status == ControlStatus.EVIDENCED and len(self.evidence) > 0

    @property
    def evidence_count(self) -> int:
        return len(self.evidence)

    def add_evidence(self, artifact: EvidenceArtifact) -> None:
        self.evidence.append(artifact)
        if self.status == ControlStatus.IMPLEMENTED:
            self.status = ControlStatus.EVIDENCED


class ComplianceAssessor:
    """
    Assesses compliance posture across ISO 27001, SOC 2, GDPR, and NIS2.
    Tracks control status, evidence collection, and audit readiness scores.
    """

    def __init__(self) -> None:
        self._controls: dict[str, ComplianceControl] = {}

    def add_control(self, control: ComplianceControl) -> None:
        self._controls[control.control_id] = control

    def update_status(
        self, control_id: str, status: ControlStatus
    ) -> bool:
        ctrl = self._controls.get(control_id)
        if ctrl is None:
            return False
        ctrl.status = status
        return True

    def add_evidence(
        self, control_id: str, artifact: EvidenceArtifact
    ) -> bool:
        ctrl = self._controls.get(control_id)
        if ctrl is None:
            return False
        ctrl.add_evidence(artifact)
        return True

    # ------------------------------------------------------------------ #
    # Framework-scoped scoring
    # ------------------------------------------------------------------ #

    def get_framework_controls(
        self, framework: ComplianceFramework
    ) -> list[ComplianceControl]:
        return [
            c
            for c in self._controls.values()
            if framework in c.frameworks
        ]

    def get_framework_score(self, framework: ComplianceFramework) -> float:
        """
        Compliance score for a specific framework (0–100).
        Evidenced = 100%, Implemented = 75%, Partial = 50%, Not implemented = 0%.
        """
        controls = self.get_framework_controls(framework)
        if not controls:
            return 0.0

        _weights = {
            ControlStatus.EVIDENCED: 1.0,
            ControlStatus.IMPLEMENTED: 0.75,
            ControlStatus.PARTIALLY_IMPLEMENTED: 0.50,
            ControlStatus.NOT_IMPLEMENTED: 0.0,
        }
        score = sum(_weights[c.status] for c in controls) / len(controls) * 100
        return round(score, 1)

    def get_audit_readiness(self, framework: ComplianceFramework) -> dict:
        controls = self.get_framework_controls(framework)
        total = len(controls)
        evidenced = sum(1 for c in controls if c.is_audit_ready)
        critical = [c for c in controls if c.is_critical]
        critical_evidenced = sum(1 for c in critical if c.is_audit_ready)
        gaps = [c for c in controls if not c.is_audit_ready]

        return {
            "framework": framework.value,
            "total_controls": total,
            "evidenced": evidenced,
            "compliance_score_pct": self.get_framework_score(framework),
            "audit_ready": evidenced == total,
            "critical_controls": len(critical),
            "critical_evidenced": critical_evidenced,
            "critical_gaps": [c.control_id for c in critical if not c.is_audit_ready],
            "gap_controls": [c.control_id for c in gaps],
        }

    # ------------------------------------------------------------------ #
    # Cross-framework reporting
    # ------------------------------------------------------------------ #

    def get_overall_summary(self) -> dict:
        all_frameworks = list(ComplianceFramework)
        scores = {f.value: self.get_framework_score(f) for f in all_frameworks}
        avg_score = round(sum(scores.values()) / len(scores), 1) if scores else 0.0

        not_implemented = [
            c.control_id
            for c in self._controls.values()
            if c.status == ControlStatus.NOT_IMPLEMENTED
        ]
        return {
            "total_controls": len(self._controls),
            "framework_scores": scores,
            "average_compliance_pct": avg_score,
            "not_implemented_count": len(not_implemented),
            "not_implemented": not_implemented,
        }

    def get_controls_by_domain(self, domain: ControlDomain) -> list[ComplianceControl]:
        return [c for c in self._controls.values() if c.domain == domain]

    def get_unevidenced_critical(self) -> list[ComplianceControl]:
        return [
            c
            for c in self._controls.values()
            if c.is_critical and not c.is_audit_ready
        ]
