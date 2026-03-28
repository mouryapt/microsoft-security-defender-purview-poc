"""Tests for PurView DLP Sensitivity Label Classifier."""

import pytest

from purview_dlp.sensitivity_classifier import (
    ContentLocation,
    DataItem,
    DLPAction,
    DLPPolicy,
    InsiderRiskIndicator,
    InsiderRiskLevel,
    SensitivityClassifier,
    SensitivityLabel,
    SensitivityTier,
)


# ------------------------------------------------------------------ #
# Fixtures
# ------------------------------------------------------------------ #

def build_classifier() -> SensitivityClassifier:
    clf = SensitivityClassifier()

    clf.add_label(SensitivityLabel(
        label_id="lbl-public",
        display_name="Public",
        tier=SensitivityTier.PUBLIC,
        auto_label_patterns=["press release", "public notice"],
    ))
    clf.add_label(SensitivityLabel(
        label_id="lbl-confidential",
        display_name="Confidential",
        tier=SensitivityTier.CONFIDENTIAL,
        auto_label_patterns=["internal only", "confidential"],
        apply_encryption=False,
    ))
    clf.add_label(SensitivityLabel(
        label_id="lbl-hc",
        display_name="Highly Confidential",
        tier=SensitivityTier.HIGHLY_CONFIDENTIAL,
        auto_label_patterns=["national insurance", "passport", "bank account", "pii"],
        apply_encryption=True,
    ))
    clf.add_label(SensitivityLabel(
        label_id="lbl-restricted",
        display_name="Restricted",
        tier=SensitivityTier.RESTRICTED,
        auto_label_patterns=["top secret", "board only", "m&a"],
        apply_encryption=True,
    ))

    clf.add_policy(DLPPolicy(
        policy_id="pol-confidential-block-external",
        display_name="Block External Share for Confidential+",
        min_tier=SensitivityTier.CONFIDENTIAL,
        locations=[
            ContentLocation.SHAREPOINT,
            ContentLocation.ONEDRIVE,
            ContentLocation.TEAMS,
        ],
        actions=[DLPAction.AUDIT, DLPAction.NOTIFY_ADMIN],
        external_share_action=DLPAction.BLOCK_EXTERNAL,
    ))

    clf.add_policy(DLPPolicy(
        policy_id="pol-hc-block-all",
        display_name="Block All for Highly Confidential+",
        min_tier=SensitivityTier.HIGHLY_CONFIDENTIAL,
        locations=list(ContentLocation),
        actions=[DLPAction.BLOCK_ALL, DLPAction.ENCRYPT, DLPAction.NOTIFY_ADMIN],
    ))

    return clf


# ------------------------------------------------------------------ #
# Auto-labelling
# ------------------------------------------------------------------ #

class TestAutoLabelling:
    def test_public_content_labelled_public(self, clf: SensitivityClassifier):
        item = DataItem(
            item_id="doc-001",
            content_snippet="This is a press release for media.",
            location=ContentLocation.SHAREPOINT,
            owner_id="user-001",
        )
        label = clf.auto_label(item)
        assert label is not None
        assert label.tier == SensitivityTier.PUBLIC

    def test_pii_content_labelled_highly_confidential(self, clf: SensitivityClassifier):
        item = DataItem(
            item_id="doc-002",
            content_snippet="Employee national insurance number NI123456A.",
            location=ContentLocation.ONEDRIVE,
            owner_id="user-002",
        )
        label = clf.auto_label(item)
        assert label is not None
        assert label.tier == SensitivityTier.HIGHLY_CONFIDENTIAL

    def test_restricted_content_labelled_restricted(self, clf: SensitivityClassifier):
        item = DataItem(
            item_id="doc-003",
            content_snippet="M&A discussion — board only.",
            location=ContentLocation.TEAMS,
            owner_id="user-003",
        )
        label = clf.auto_label(item)
        assert label is not None
        assert label.tier == SensitivityTier.RESTRICTED

    def test_no_match_returns_none(self, clf: SensitivityClassifier):
        item = DataItem(
            item_id="doc-004",
            content_snippet="Meeting notes from last week.",
            location=ContentLocation.EXCHANGE,
            owner_id="user-001",
        )
        label = clf.auto_label(item)
        assert label is None

    def test_highest_tier_wins_when_multiple_match(self, clf: SensitivityClassifier):
        item = DataItem(
            item_id="doc-005",
            content_snippet="confidential pii national insurance top secret",
            location=ContentLocation.SHAREPOINT,
            owner_id="user-001",
        )
        label = clf.auto_label(item)
        assert label is not None
        assert label.tier == SensitivityTier.RESTRICTED

    def test_detected_patterns_populated(self, clf: SensitivityClassifier):
        item = DataItem(
            item_id="doc-006",
            content_snippet="bank account details enclosed",
            location=ContentLocation.ONEDRIVE,
            owner_id="user-001",
        )
        clf.auto_label(item)
        assert len(item.detected_patterns) > 0

    def test_effective_tier_uses_assigned_label(self, clf: SensitivityClassifier):
        item = DataItem(
            item_id="doc-007",
            content_snippet="no patterns here",
            location=ContentLocation.SHAREPOINT,
            owner_id="user-001",
        )
        label = clf._labels["lbl-confidential"]
        item.assigned_label = label
        assert item.effective_tier == SensitivityTier.CONFIDENTIAL

    @pytest.fixture
    def clf(self) -> SensitivityClassifier:
        return build_classifier()


# ------------------------------------------------------------------ #
# DLP policy evaluation
# ------------------------------------------------------------------ #

class TestDLPEvaluation:
    def test_public_item_not_blocked(self, clf: SensitivityClassifier):
        item = DataItem(
            item_id="doc-public",
            content_snippet="press release",
            location=ContentLocation.SHAREPOINT,
            owner_id="user-001",
        )
        clf.auto_label(item)
        result = clf.evaluate_item(item)
        assert not result["blocked"]

    def test_hc_item_blocked(self, clf: SensitivityClassifier):
        item = DataItem(
            item_id="doc-hc",
            content_snippet="passport number AB123456",
            location=ContentLocation.SHAREPOINT,
            owner_id="user-001",
        )
        clf.auto_label(item)
        result = clf.evaluate_item(item)
        assert result["blocked"]

    def test_confidential_external_share_blocked(self, clf: SensitivityClassifier):
        item = DataItem(
            item_id="doc-conf",
            content_snippet="internal only — project roadmap",
            location=ContentLocation.SHAREPOINT,
            owner_id="user-001",
            is_external_recipient=True,
        )
        clf.auto_label(item)
        result = clf.evaluate_item(item)
        assert result["blocked"]

    def test_confidential_internal_share_not_blocked(self, clf: SensitivityClassifier):
        item = DataItem(
            item_id="doc-conf-int",
            content_snippet="internal only memo",
            location=ContentLocation.SHAREPOINT,
            owner_id="user-001",
            is_external_recipient=False,
        )
        clf.auto_label(item)
        result = clf.evaluate_item(item)
        assert not result["blocked"]

    def test_evaluation_includes_policy_results(self, clf: SensitivityClassifier):
        item = DataItem(
            item_id="doc-eval",
            content_snippet="bank account transfer",
            location=ContentLocation.EXCHANGE,
            owner_id="user-001",
        )
        clf.auto_label(item)
        result = clf.evaluate_item(item)
        assert "policy_results" in result
        assert isinstance(result["policy_results"], list)

    def test_wrong_location_not_blocked(self, clf: SensitivityClassifier):
        # Confidential external block only covers SP/OD/Teams, not Endpoint
        item = DataItem(
            item_id="doc-endpoint",
            content_snippet="internal only report",
            location=ContentLocation.ENDPOINT,
            owner_id="user-001",
            is_external_recipient=True,
        )
        clf.auto_label(item)
        result = clf.evaluate_item(item)
        # pol-confidential-block-external doesn't cover ENDPOINT
        # pol-hc-block-all covers all, but this is CONFIDENTIAL not HC
        assert not result["blocked"]

    @pytest.fixture
    def clf(self) -> SensitivityClassifier:
        return build_classifier()


# ------------------------------------------------------------------ #
# Insider risk
# ------------------------------------------------------------------ #

class TestInsiderRisk:
    def test_initial_risk_score_zero(self, clf: SensitivityClassifier):
        assert clf.get_user_risk_score("user-unknown") == 0

    def test_record_indicator_accumulates_score(self, clf: SensitivityClassifier):
        clf.record_risk_indicator(InsiderRiskIndicator(
            indicator_id="ind-001",
            user_id="user-001",
            action_type="large_download",
            risk_level=InsiderRiskLevel.MODERATE,
            item_tier=SensitivityTier.HIGHLY_CONFIDENTIAL,
            score_delta=30,
        ))
        assert clf.get_user_risk_score("user-001") == 30

    def test_risk_score_capped_at_100(self, clf: SensitivityClassifier):
        for i in range(5):
            clf.record_risk_indicator(InsiderRiskIndicator(
                indicator_id=f"ind-{i}",
                user_id="risky-user",
                action_type="exfil",
                risk_level=InsiderRiskLevel.SEVERE,
                item_tier=SensitivityTier.RESTRICTED,
                score_delta=30,
            ))
        assert clf.get_user_risk_score("risky-user") == 100

    def test_high_risk_users_above_threshold(self, clf: SensitivityClassifier):
        clf.record_risk_indicator(InsiderRiskIndicator(
            indicator_id="ind-h1",
            user_id="suspect-001",
            action_type="bulk_copy",
            risk_level=InsiderRiskLevel.SEVERE,
            item_tier=SensitivityTier.HIGHLY_CONFIDENTIAL,
            score_delta=70,
        ))
        clf.record_risk_indicator(InsiderRiskIndicator(
            indicator_id="ind-h2",
            user_id="safe-001",
            action_type="view",
            risk_level=InsiderRiskLevel.MINOR,
            item_tier=SensitivityTier.INTERNAL,
            score_delta=5,
        ))
        high_risk = clf.get_high_risk_users(threshold=60)
        assert "suspect-001" in high_risk
        assert "safe-001" not in high_risk

    @pytest.fixture
    def clf(self) -> SensitivityClassifier:
        return build_classifier()


# ------------------------------------------------------------------ #
# Classification summary
# ------------------------------------------------------------------ #

class TestClassificationSummary:
    def test_summary_reflects_labelled_items(self, clf: SensitivityClassifier):
        for i, content in enumerate([
            "press release",
            "bank account details",
            "internal only report",
            "top secret board meeting",
        ]):
            item = DataItem(
                item_id=f"doc-{i}",
                content_snippet=content,
                location=ContentLocation.SHAREPOINT,
                owner_id="user-001",
            )
            clf.auto_label(item)

        summary = clf.get_classification_summary()
        assert summary["total_items"] == 4
        assert summary["labelled_items"] == 4
        assert summary["labelling_coverage_pct"] == 100.0

    def test_summary_empty_classifier(self):
        clf = SensitivityClassifier()
        summary = clf.get_classification_summary()
        assert summary["total_items"] == 0
        assert summary["labelling_coverage_pct"] == 0.0

    @pytest.fixture
    def clf(self) -> SensitivityClassifier:
        return build_classifier()
