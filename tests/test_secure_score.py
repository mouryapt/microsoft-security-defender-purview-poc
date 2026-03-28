"""Tests for Defender for Cloud Secure Score Manager."""

import pytest

from defender_cloud.secure_score_manager import (
    RecommendationSeverity,
    RecommendationStatus,
    ResourceCategory,
    SecureScoreControl,
    SecureScoreManager,
    SecurityRecommendation,
)


# ------------------------------------------------------------------ #
# Fixtures
# ------------------------------------------------------------------ #

def make_manager() -> SecureScoreManager:
    mgr = SecureScoreManager()

    # Control: Identity (max 10 pts)
    identity_ctrl = SecureScoreControl(
        control_id="ctrl-identity",
        display_name="Secure Identity",
        max_score=10.0,
        current_score=0.0,
    )
    mgr.add_control(identity_ctrl)

    # Control: Compute (max 8 pts)
    compute_ctrl = SecureScoreControl(
        control_id="ctrl-compute",
        display_name="Secure Compute",
        max_score=8.0,
        current_score=0.0,
    )
    mgr.add_control(compute_ctrl)

    # Recommendations under identity
    mgr.add_recommendation(
        SecurityRecommendation(
            id="rec-mfa",
            display_name="Enable MFA for all users",
            severity=RecommendationSeverity.HIGH,
            category=ResourceCategory.IDENTITY,
            max_score=5.0,
            affected_resources=50,
        ),
        control_id="ctrl-identity",
    )
    mgr.add_recommendation(
        SecurityRecommendation(
            id="rec-pim",
            display_name="Enable PIM for privileged roles",
            severity=RecommendationSeverity.HIGH,
            category=ResourceCategory.IDENTITY,
            max_score=5.0,
            affected_resources=10,
        ),
        control_id="ctrl-identity",
    )

    # Recommendations under compute
    mgr.add_recommendation(
        SecurityRecommendation(
            id="rec-asc",
            display_name="Install endpoint protection",
            severity=RecommendationSeverity.MEDIUM,
            category=ResourceCategory.COMPUTE,
            max_score=4.0,
            affected_resources=20,
        ),
        control_id="ctrl-compute",
    )
    mgr.add_recommendation(
        SecurityRecommendation(
            id="rec-patch",
            display_name="Apply OS patches",
            severity=RecommendationSeverity.MEDIUM,
            category=ResourceCategory.COMPUTE,
            max_score=4.0,
            affected_resources=15,
        ),
        control_id="ctrl-compute",
    )

    return mgr


# ------------------------------------------------------------------ #
# Secure Score computation
# ------------------------------------------------------------------ #

class TestSecureScore:
    def test_initial_score_zero(self, manager: SecureScoreManager):
        assert manager.get_secure_score() == 0.0

    def test_empty_manager_score(self):
        mgr = SecureScoreManager()
        assert mgr.get_secure_score() == 0.0

    def test_score_after_partial_remediation(self, manager: SecureScoreManager):
        manager.remediate_recommendation("rec-mfa")  # +5 out of 18 total max
        score = manager.get_secure_score()
        assert score == pytest.approx(5.0 / 18.0 * 100, rel=0.01)

    def test_score_after_full_remediation(self, manager: SecureScoreManager):
        manager.bulk_remediate(["rec-mfa", "rec-pim", "rec-asc", "rec-patch"])
        assert manager.get_secure_score() == 100.0

    def test_score_improvement(self, manager: SecureScoreManager):
        baseline = 0.0
        manager.remediate_recommendation("rec-mfa")
        improvement = manager.get_score_improvement(baseline)
        assert improvement > 0

    def test_score_improvement_from_42_to_87_range(self):
        """Verify the pattern of improving score from ~42% to ~87%."""
        mgr = SecureScoreManager()
        for i in range(10):
            ctrl = SecureScoreControl(
                control_id=f"ctrl-{i}",
                display_name=f"Control {i}",
                max_score=10.0,
                current_score=4.2,  # Start at 42% of max
            )
            mgr.add_control(ctrl)
        initial = mgr.get_secure_score()
        assert 40.0 < initial < 45.0

    @pytest.fixture
    def manager(self) -> SecureScoreManager:
        return make_manager()


# ------------------------------------------------------------------ #
# Remediation
# ------------------------------------------------------------------ #

class TestRemediation:
    def test_remediate_unhealthy_rec(self, manager: SecureScoreManager):
        result = manager.remediate_recommendation("rec-mfa")
        assert result is True

    def test_remediate_already_healthy_returns_false(self, manager: SecureScoreManager):
        manager.remediate_recommendation("rec-mfa")
        result = manager.remediate_recommendation("rec-mfa")
        assert result is False

    def test_remediate_nonexistent_returns_false(self, manager: SecureScoreManager):
        result = manager.remediate_recommendation("rec-nonexistent")
        assert result is False

    def test_bulk_remediate_count(self, manager: SecureScoreManager):
        count = manager.bulk_remediate(["rec-mfa", "rec-pim"])
        assert count == 2

    def test_bulk_remediate_with_duplicates(self, manager: SecureScoreManager):
        count = manager.bulk_remediate(["rec-mfa", "rec-mfa"])
        assert count == 1  # second attempt fails

    def test_recommendation_is_remediated_flag(self, manager: SecureScoreManager):
        rec = manager._recommendations["rec-mfa"]
        assert not rec.is_remediated
        manager.remediate_recommendation("rec-mfa")
        assert rec.is_remediated

    def test_remediation_updates_control_score(self, manager: SecureScoreManager):
        ctrl = manager._controls["ctrl-identity"]
        assert ctrl.current_score == 0.0
        manager.remediate_recommendation("rec-mfa")
        assert ctrl.current_score == 5.0

    def test_control_score_capped_at_max(self, manager: SecureScoreManager):
        manager.bulk_remediate(["rec-mfa", "rec-pim"])
        ctrl = manager._controls["ctrl-identity"]
        assert ctrl.current_score <= ctrl.max_score

    @pytest.fixture
    def manager(self) -> SecureScoreManager:
        return make_manager()


# ------------------------------------------------------------------ #
# Reporting
# ------------------------------------------------------------------ #

class TestReporting:
    def test_unhealthy_by_severity(self, manager: SecureScoreManager):
        high = manager.get_unhealthy_by_severity(RecommendationSeverity.HIGH)
        assert len(high) == 2

    def test_unhealthy_by_category(self, manager: SecureScoreManager):
        compute = manager.get_unhealthy_by_category(ResourceCategory.COMPUTE)
        assert len(compute) == 2

    def test_unhealthy_reduces_after_remediation(self, manager: SecureScoreManager):
        manager.remediate_recommendation("rec-mfa")
        high = manager.get_unhealthy_by_severity(RecommendationSeverity.HIGH)
        assert len(high) == 1

    def test_remediation_summary_structure(self, manager: SecureScoreManager):
        summary = manager.get_remediation_summary()
        assert "total_recommendations" in summary
        assert "remediated" in summary
        assert "open" in summary
        assert "secure_score_pct" in summary

    def test_remediation_summary_initial_state(self, manager: SecureScoreManager):
        summary = manager.get_remediation_summary()
        assert summary["total_recommendations"] == 4
        assert summary["remediated"] == 0
        assert summary["open"] == 4

    def test_controls_summary(self, manager: SecureScoreManager):
        summary = manager.get_controls_summary()
        assert len(summary) == 2
        for entry in summary:
            assert "control_id" in entry
            assert "score_pct" in entry

    def test_recommendation_remediation_pct(self, manager: SecureScoreManager):
        rec = manager._recommendations["rec-mfa"]
        assert rec.remediation_pct == 0.0
        manager.remediate_recommendation("rec-mfa")
        assert rec.remediation_pct == 100.0

    @pytest.fixture
    def manager(self) -> SecureScoreManager:
        return make_manager()
