"""
PurView DLP Sensitivity Label Classifier

Models a 5-tier sensitivity label framework with auto-labelling rules,
DLP policy enforcement, and insider risk indicator tracking.
Implements the GDPR-compliant data classification approach from
Mourya's PurView deployment work.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class SensitivityTier(Enum):
    """Five-tier sensitivity classification aligned with GDPR/NIS2."""

    PUBLIC = 1
    INTERNAL = 2
    CONFIDENTIAL = 3
    HIGHLY_CONFIDENTIAL = 4
    RESTRICTED = 5


class DLPAction(Enum):
    ALLOW = "Allow"
    AUDIT = "Audit"
    WARN = "WarnUser"
    BLOCK_EXTERNAL = "BlockExternalSharing"
    BLOCK_ALL = "BlockAll"
    ENCRYPT = "Encrypt"
    NOTIFY_ADMIN = "NotifyAdmin"


class ContentLocation(Enum):
    EXCHANGE = "Exchange"
    SHAREPOINT = "SharePoint"
    ONEDRIVE = "OneDrive"
    TEAMS = "Teams"
    ENDPOINT = "Endpoint"


class InsiderRiskLevel(Enum):
    NONE = "None"
    MINOR = "Minor"
    MODERATE = "Moderate"
    SEVERE = "Severe"


@dataclass
class SensitivityLabel:
    """A PurView sensitivity label definition."""

    label_id: str
    display_name: str
    tier: SensitivityTier
    description: str = ""
    auto_label_patterns: list[str] = field(default_factory=list)
    apply_encryption: bool = False
    apply_content_marking: bool = True
    allow_external_sharing: bool = True

    @property
    def requires_encryption(self) -> bool:
        return self.tier in {
            SensitivityTier.HIGHLY_CONFIDENTIAL,
            SensitivityTier.RESTRICTED,
        } or self.apply_encryption


@dataclass
class DataItem:
    """A piece of content to be classified and DLP-evaluated."""

    item_id: str
    content_snippet: str
    location: ContentLocation
    owner_id: str
    assigned_label: Optional[SensitivityLabel] = None
    detected_patterns: list[str] = field(default_factory=list)
    is_external_recipient: bool = False
    insider_risk_score: int = 0  # 0-100

    @property
    def effective_tier(self) -> SensitivityTier:
        if self.assigned_label:
            return self.assigned_label.tier
        return SensitivityTier.INTERNAL  # default


@dataclass
class DLPPolicy:
    """A DLP policy with conditions and enforcement actions."""

    policy_id: str
    display_name: str
    min_tier: SensitivityTier
    locations: list[ContentLocation]
    actions: list[DLPAction]
    external_share_action: DLPAction = DLPAction.BLOCK_EXTERNAL
    notify_on_trigger: bool = True
    enabled: bool = True

    def applies_to(self, item: DataItem) -> bool:
        if not self.enabled:
            return False
        if item.location not in self.locations:
            return False
        return item.effective_tier.value >= self.min_tier.value

    def evaluate(self, item: DataItem) -> dict:
        if not self.applies_to(item):
            return {
                "policy_id": self.policy_id,
                "applies": False,
                "actions": [],
                "blocked": False,
            }

        actions = list(self.actions)
        if item.is_external_recipient:
            actions.append(self.external_share_action)

        blocked = DLPAction.BLOCK_ALL in actions or (
            item.is_external_recipient
            and self.external_share_action
            in {DLPAction.BLOCK_EXTERNAL, DLPAction.BLOCK_ALL}
        )

        return {
            "policy_id": self.policy_id,
            "applies": True,
            "actions": [a.value for a in set(actions)],
            "blocked": blocked,
        }


@dataclass
class InsiderRiskIndicator:
    """An insider risk signal for a user action."""

    indicator_id: str
    user_id: str
    action_type: str
    risk_level: InsiderRiskLevel
    item_tier: SensitivityTier
    score_delta: int = 0


class SensitivityClassifier:
    """
    Central classifier combining auto-labelling, DLP policy enforcement,
    and insider risk signal aggregation.
    """

    def __init__(self) -> None:
        self._labels: dict[str, SensitivityLabel] = {}
        self._policies: list[DLPPolicy] = []
        self._risk_indicators: list[InsiderRiskIndicator] = []
        self._classified_items: dict[str, DataItem] = {}

    # ------------------------------------------------------------------ #
    # Configuration
    # ------------------------------------------------------------------ #

    def add_label(self, label: SensitivityLabel) -> None:
        self._labels[label.label_id] = label

    def add_policy(self, policy: DLPPolicy) -> None:
        self._policies.append(policy)

    # ------------------------------------------------------------------ #
    # Auto-labelling
    # ------------------------------------------------------------------ #

    def auto_label(self, item: DataItem) -> Optional[SensitivityLabel]:
        """
        Apply the highest-tier matching label based on content patterns.
        Returns the matched label (or None) and updates item.assigned_label.
        """
        best_label: Optional[SensitivityLabel] = None
        for label in sorted(
            self._labels.values(), key=lambda l: l.tier.value, reverse=True
        ):
            for pattern in label.auto_label_patterns:
                if pattern.lower() in item.content_snippet.lower():
                    item.detected_patterns.append(pattern)
                    if best_label is None or label.tier.value > best_label.tier.value:
                        best_label = label
                    break  # found a match for this label; check next label

        if best_label:
            item.assigned_label = best_label

        self._classified_items[item.item_id] = item
        return best_label

    # ------------------------------------------------------------------ #
    # DLP evaluation
    # ------------------------------------------------------------------ #

    def evaluate_item(self, item: DataItem) -> dict:
        """
        Evaluate all DLP policies against a data item.
        Returns aggregated enforcement outcome.
        """
        self._classified_items[item.item_id] = item
        results = [p.evaluate(item) for p in self._policies]
        applicable = [r for r in results if r["applies"]]
        blocked = any(r["blocked"] for r in applicable)
        all_actions = {a for r in applicable for a in r["actions"]}

        return {
            "item_id": item.item_id,
            "tier": item.effective_tier.name,
            "label": item.assigned_label.display_name if item.assigned_label else None,
            "applicable_policies": len(applicable),
            "blocked": blocked,
            "actions": sorted(all_actions),
            "policy_results": results,
        }

    # ------------------------------------------------------------------ #
    # Insider risk
    # ------------------------------------------------------------------ #

    def record_risk_indicator(self, indicator: InsiderRiskIndicator) -> None:
        self._risk_indicators.append(indicator)

    def get_user_risk_score(self, user_id: str) -> int:
        """Aggregate insider risk score for a user (capped at 100)."""
        total = sum(
            i.score_delta
            for i in self._risk_indicators
            if i.user_id == user_id
        )
        return min(total, 100)

    def get_high_risk_users(self, threshold: int = 60) -> list[str]:
        """Return user IDs with aggregate risk score >= threshold."""
        user_ids = {i.user_id for i in self._risk_indicators}
        return [u for u in user_ids if self.get_user_risk_score(u) >= threshold]

    # ------------------------------------------------------------------ #
    # Reporting
    # ------------------------------------------------------------------ #

    def get_classification_summary(self) -> dict:
        items = list(self._classified_items.values())
        labelled = [i for i in items if i.assigned_label is not None]
        tier_counts: dict[str, int] = {}
        for item in labelled:
            tier_name = item.assigned_label.tier.name  # type: ignore[union-attr]
            tier_counts[tier_name] = tier_counts.get(tier_name, 0) + 1

        return {
            "total_items": len(items),
            "labelled_items": len(labelled),
            "unlabelled_items": len(items) - len(labelled),
            "labelling_coverage_pct": round(
                len(labelled) / len(items) * 100, 1
            ) if items else 0.0,
            "by_tier": tier_counts,
        }
