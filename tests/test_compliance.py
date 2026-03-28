"""Tests for Compliance Control Framework (ISO 27001 / SOC 2 / GDPR / NIS2)."""

import pytest

from compliance.compliance_framework import (
    ComplianceAssessor,
    ComplianceControl,
    ComplianceFramework,
    ControlDomain,
    ControlStatus,
    EvidenceArtifact,
    EvidenceType,
)


# ------------------------------------------------------------------ #
# Fixtures
# ------------------------------------------------------------------ #

def build_assessor() -> ComplianceAssessor:
    assessor = ComplianceAssessor()

    # Access Control — ISO 27001 + GDPR
    assessor.add_control(ComplianceControl(
        control_id="ac-01",
        display_name="Privileged Access Management",
        domain=ControlDomain.ACCESS_CONTROL,
        frameworks=[ComplianceFramework.ISO_27001, ComplianceFramework.SOC_2],
        is_critical=True,
    ))
    assessor.add_control(ComplianceControl(
        control_id="ac-02",
        display_name="MFA for All Administrative Access",
        domain=ControlDomain.IDENTITY_MANAGEMENT,
        frameworks=[
            ComplianceFramework.ISO_27001,
            ComplianceFramework.SOC_2,
            ComplianceFramework.NIS2,
        ],
        is_critical=True,
    ))
    # Data protection — GDPR
    assessor.add_control(ComplianceControl(
        control_id="dp-01",
        display_name="Personal Data Encryption at Rest",
        domain=ControlDomain.DATA_PROTECTION,
        frameworks=[ComplianceFramework.GDPR, ComplianceFramework.ISO_27001],
    ))
    assessor.add_control(ComplianceControl(
        control_id="dp-02",
        display_name="Data Subject Rights Process",
        domain=ControlDomain.DATA_PROTECTION,
        frameworks=[ComplianceFramework.GDPR],
    ))
    # Incident management — NIS2 + ISO 27001
    assessor.add_control(ComplianceControl(
        control_id="im-01",
        display_name="Incident Response Plan",
        domain=ControlDomain.INCIDENT_MANAGEMENT,
        frameworks=[
            ComplianceFramework.ISO_27001,
            ComplianceFramework.NIS2,
            ComplianceFramework.SOC_2,
        ],
    ))

    return assessor


def make_evidence(artifact_id: str = "ev-001") -> EvidenceArtifact:
    return EvidenceArtifact(
        artifact_id=artifact_id,
        evidence_type=EvidenceType.CONFIG_EXPORT,
        description="Screenshot of PIM configuration",
        collected_by="mourya.padmanabhuni",
        collection_date="2024-06-15",
    )


# ------------------------------------------------------------------ #
# Control status management
# ------------------------------------------------------------------ #

class TestControlStatus:
    def test_initial_status_not_implemented(self, assessor: ComplianceAssessor):
        ctrl = assessor._controls["ac-01"]
        assert ctrl.status == ControlStatus.NOT_IMPLEMENTED

    def test_update_status_to_implemented(self, assessor: ComplianceAssessor):
        result = assessor.update_status("ac-01", ControlStatus.IMPLEMENTED)
        assert result is True
        assert assessor._controls["ac-01"].status == ControlStatus.IMPLEMENTED

    def test_update_status_nonexistent_returns_false(self, assessor: ComplianceAssessor):
        result = assessor.update_status("ctrl-nonexistent", ControlStatus.IMPLEMENTED)
        assert result is False

    def test_add_evidence_promotes_to_evidenced(self, assessor: ComplianceAssessor):
        assessor.update_status("ac-01", ControlStatus.IMPLEMENTED)
        result = assessor.add_evidence("ac-01", make_evidence())
        assert result is True
        assert assessor._controls["ac-01"].status == ControlStatus.EVIDENCED

    def test_add_evidence_nonexistent_returns_false(self, assessor: ComplianceAssessor):
        result = assessor.add_evidence("ctrl-x", make_evidence())
        assert result is False

    def test_is_audit_ready_requires_evidence(self, assessor: ComplianceAssessor):
        assessor.update_status("ac-01", ControlStatus.IMPLEMENTED)
        assert not assessor._controls["ac-01"].is_audit_ready
        assessor.add_evidence("ac-01", make_evidence())
        assert assessor._controls["ac-01"].is_audit_ready

    def test_evidence_count(self, assessor: ComplianceAssessor):
        assessor.update_status("dp-01", ControlStatus.IMPLEMENTED)
        assessor.add_evidence("dp-01", make_evidence("ev-001"))
        assessor.add_evidence("dp-01", make_evidence("ev-002"))
        assert assessor._controls["dp-01"].evidence_count == 2

    @pytest.fixture
    def assessor(self) -> ComplianceAssessor:
        return build_assessor()


# ------------------------------------------------------------------ #
# Framework scoring
# ------------------------------------------------------------------ #

class TestFrameworkScoring:
    def test_initial_framework_score_zero(self, assessor: ComplianceAssessor):
        score = assessor.get_framework_score(ComplianceFramework.ISO_27001)
        assert score == 0.0

    def test_framework_score_increases_with_implementation(self, assessor: ComplianceAssessor):
        assessor.update_status("ac-01", ControlStatus.IMPLEMENTED)
        score = assessor.get_framework_score(ComplianceFramework.ISO_27001)
        assert score > 0.0

    def test_evidenced_scores_higher_than_implemented(self, assessor: ComplianceAssessor):
        assessor.update_status("ac-02", ControlStatus.IMPLEMENTED)
        score_impl = assessor.get_framework_score(ComplianceFramework.ISO_27001)
        assessor.add_evidence("ac-02", make_evidence())
        score_evidenced = assessor.get_framework_score(ComplianceFramework.ISO_27001)
        assert score_evidenced > score_impl

    def test_framework_score_100_when_all_evidenced(self, assessor: ComplianceAssessor):
        gdpr_controls = assessor.get_framework_controls(ComplianceFramework.GDPR)
        for ctrl in gdpr_controls:
            assessor.update_status(ctrl.control_id, ControlStatus.IMPLEMENTED)
            assessor.add_evidence(ctrl.control_id, make_evidence(f"ev-{ctrl.control_id}"))
        score = assessor.get_framework_score(ComplianceFramework.GDPR)
        assert score == 100.0

    def test_framework_with_no_controls_scores_zero(self):
        assessor = ComplianceAssessor()
        score = assessor.get_framework_score(ComplianceFramework.SOC_2)
        assert score == 0.0

    @pytest.fixture
    def assessor(self) -> ComplianceAssessor:
        return build_assessor()


# ------------------------------------------------------------------ #
# Audit readiness
# ------------------------------------------------------------------ #

class TestAuditReadiness:
    def test_audit_not_ready_initially(self, assessor: ComplianceAssessor):
        readiness = assessor.get_audit_readiness(ComplianceFramework.ISO_27001)
        assert not readiness["audit_ready"]

    def test_critical_controls_identified(self, assessor: ComplianceAssessor):
        readiness = assessor.get_audit_readiness(ComplianceFramework.ISO_27001)
        assert readiness["critical_controls"] == 2  # ac-01, ac-02

    def test_critical_gaps_listed(self, assessor: ComplianceAssessor):
        readiness = assessor.get_audit_readiness(ComplianceFramework.ISO_27001)
        assert "ac-01" in readiness["critical_gaps"]
        assert "ac-02" in readiness["critical_gaps"]

    def test_critical_gap_removed_after_evidenced(self, assessor: ComplianceAssessor):
        assessor.update_status("ac-01", ControlStatus.IMPLEMENTED)
        assessor.add_evidence("ac-01", make_evidence())
        readiness = assessor.get_audit_readiness(ComplianceFramework.ISO_27001)
        assert "ac-01" not in readiness["critical_gaps"]

    def test_fully_evidenced_is_audit_ready(self, assessor: ComplianceAssessor):
        iso_controls = assessor.get_framework_controls(ComplianceFramework.ISO_27001)
        for ctrl in iso_controls:
            assessor.update_status(ctrl.control_id, ControlStatus.IMPLEMENTED)
            assessor.add_evidence(ctrl.control_id, make_evidence(f"ev-{ctrl.control_id}"))
        readiness = assessor.get_audit_readiness(ComplianceFramework.ISO_27001)
        assert readiness["audit_ready"]

    @pytest.fixture
    def assessor(self) -> ComplianceAssessor:
        return build_assessor()


# ------------------------------------------------------------------ #
# Overall summary
# ------------------------------------------------------------------ #

class TestOverallSummary:
    def test_summary_structure(self, assessor: ComplianceAssessor):
        summary = assessor.get_overall_summary()
        assert "total_controls" in summary
        assert "framework_scores" in summary
        assert "average_compliance_pct" in summary
        assert "not_implemented_count" in summary

    def test_summary_total_controls(self, assessor: ComplianceAssessor):
        summary = assessor.get_overall_summary()
        assert summary["total_controls"] == 5

    def test_unevidenced_critical_controls(self, assessor: ComplianceAssessor):
        gaps = assessor.get_unevidenced_critical()
        assert len(gaps) == 2

    def test_unevidenced_critical_reduces_after_remediation(self, assessor: ComplianceAssessor):
        assessor.update_status("ac-01", ControlStatus.IMPLEMENTED)
        assessor.add_evidence("ac-01", make_evidence())
        gaps = assessor.get_unevidenced_critical()
        assert len(gaps) == 1

    def test_controls_by_domain(self, assessor: ComplianceAssessor):
        dp_controls = assessor.get_controls_by_domain(ControlDomain.DATA_PROTECTION)
        assert len(dp_controls) == 2

    @pytest.fixture
    def assessor(self) -> ComplianceAssessor:
        return build_assessor()
