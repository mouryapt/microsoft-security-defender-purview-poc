"""
Defender for Cloud Secure Score Manager

Simulates Secure Score management: ingesting security recommendations,
tracking remediation progress, and computing posture improvements.
Mirrors the workflow used to improve Secure Score from 42% to 87%.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class RecommendationSeverity(Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class RecommendationStatus(Enum):
    UNHEALTHY = "Unhealthy"
    HEALTHY = "Healthy"
    NOT_APPLICABLE = "NotApplicable"
    EXEMPTED = "Exempted"


class ResourceCategory(Enum):
    COMPUTE = "Compute"
    STORAGE = "Storage"
    NETWORKING = "Networking"
    IDENTITY = "Identity"
    DATA = "Data"
    APPSERVICE = "AppService"
    KEYVAULT = "KeyVault"


@dataclass
class SecurityRecommendation:
    """A single Defender for Cloud security recommendation."""

    id: str
    display_name: str
    severity: RecommendationSeverity
    category: ResourceCategory
    status: RecommendationStatus = RecommendationStatus.UNHEALTHY
    max_score: float = 0.0
    current_score: float = 0.0
    affected_resources: int = 0
    remediated_resources: int = 0
    description: str = ""
    remediation_steps: str = ""

    @property
    def is_remediated(self) -> bool:
        return self.status == RecommendationStatus.HEALTHY

    @property
    def remediation_pct(self) -> float:
        if self.affected_resources == 0:
            return 100.0
        return round(self.remediated_resources / self.affected_resources * 100, 1)


@dataclass
class SecureScoreControl:
    """A scored control grouping related recommendations."""

    control_id: str
    display_name: str
    max_score: float
    current_score: float = 0.0
    recommendations: list[SecurityRecommendation] = field(default_factory=list)

    @property
    def score_pct(self) -> float:
        if self.max_score == 0:
            return 0.0
        return round(self.current_score / self.max_score * 100, 1)

    @property
    def is_fully_remediated(self) -> bool:
        return self.current_score >= self.max_score


class SecureScoreManager:
    """
    Manages Defender for Cloud Secure Score tracking and remediation.

    Computes overall Secure Score as: sum(current_scores) / sum(max_scores) * 100
    Tracks recommendations across categories, severity tiers, and remediation state.
    """

    def __init__(self) -> None:
        self._controls: dict[str, SecureScoreControl] = {}
        self._recommendations: dict[str, SecurityRecommendation] = {}

    # ------------------------------------------------------------------ #
    # Ingestion
    # ------------------------------------------------------------------ #

    def add_control(self, control: SecureScoreControl) -> None:
        self._controls[control.control_id] = control

    def add_recommendation(
        self,
        rec: SecurityRecommendation,
        control_id: str,
    ) -> None:
        """Register a recommendation and attach it to a control."""
        self._recommendations[rec.id] = rec
        if control_id in self._controls:
            self._controls[control_id].recommendations.append(rec)

    # ------------------------------------------------------------------ #
    # Remediation
    # ------------------------------------------------------------------ #

    def remediate_recommendation(self, rec_id: str) -> bool:
        """Mark a recommendation as healthy and propagate score delta."""
        rec = self._recommendations.get(rec_id)
        if rec is None or rec.is_remediated:
            return False

        rec.status = RecommendationStatus.HEALTHY
        rec.remediated_resources = rec.affected_resources

        # Update the parent control's current score
        for control in self._controls.values():
            if rec in control.recommendations:
                control.current_score = min(
                    control.current_score + rec.max_score,
                    control.max_score,
                )
                break

        return True

    def bulk_remediate(self, rec_ids: list[str]) -> int:
        """Remediate multiple recommendations, return count of successes."""
        return sum(1 for rid in rec_ids if self.remediate_recommendation(rid))

    # ------------------------------------------------------------------ #
    # Score computation
    # ------------------------------------------------------------------ #

    def get_secure_score(self) -> float:
        """Overall Secure Score as a percentage (0–100)."""
        total_max = sum(c.max_score for c in self._controls.values())
        total_current = sum(c.current_score for c in self._controls.values())
        if total_max == 0:
            return 0.0
        return round(total_current / total_max * 100, 1)

    def get_score_improvement(self, baseline_score: float) -> float:
        """Points of Secure Score gained vs a baseline."""
        return round(self.get_secure_score() - baseline_score, 1)

    # ------------------------------------------------------------------ #
    # Reporting
    # ------------------------------------------------------------------ #

    def get_unhealthy_by_severity(
        self, severity: RecommendationSeverity
    ) -> list[SecurityRecommendation]:
        return [
            r
            for r in self._recommendations.values()
            if r.severity == severity and not r.is_remediated
        ]

    def get_unhealthy_by_category(
        self, category: ResourceCategory
    ) -> list[SecurityRecommendation]:
        return [
            r
            for r in self._recommendations.values()
            if r.category == category and not r.is_remediated
        ]

    def get_remediation_summary(self) -> dict:
        total = len(self._recommendations)
        remediated = sum(1 for r in self._recommendations.values() if r.is_remediated)
        high_open = len(self.get_unhealthy_by_severity(RecommendationSeverity.HIGH))
        medium_open = len(
            self.get_unhealthy_by_severity(RecommendationSeverity.MEDIUM)
        )
        return {
            "total_recommendations": total,
            "remediated": remediated,
            "open": total - remediated,
            "high_severity_open": high_open,
            "medium_severity_open": medium_open,
            "remediation_pct": round(remediated / total * 100, 1) if total else 0.0,
            "secure_score_pct": self.get_secure_score(),
        }

    def get_controls_summary(self) -> list[dict]:
        return [
            {
                "control_id": c.control_id,
                "display_name": c.display_name,
                "score_pct": c.score_pct,
                "fully_remediated": c.is_fully_remediated,
            }
            for c in sorted(
                self._controls.values(), key=lambda x: x.score_pct, reverse=True
            )
        ]
