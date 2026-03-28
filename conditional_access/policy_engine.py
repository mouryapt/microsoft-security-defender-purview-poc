"""
Entra ID Conditional Access Policy Engine

Models Conditional Access policy evaluation: conditions (user risk, sign-in risk,
device compliance, location, platform) and grant/session controls.
Mirrors policy deployment and PIM integration used across 500+ identity estate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class RiskLevel(Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class DeviceComplianceState(Enum):
    COMPLIANT = "Compliant"
    NON_COMPLIANT = "NonCompliant"
    UNKNOWN = "Unknown"
    NOT_REGISTERED = "NotRegistered"


class GrantControl(Enum):
    REQUIRE_MFA = "RequireMFA"
    REQUIRE_COMPLIANT_DEVICE = "RequireCompliantDevice"
    REQUIRE_HYBRID_AD_JOIN = "RequireHybridADJoin"
    BLOCK_ACCESS = "BlockAccess"


class PolicyState(Enum):
    ENABLED = "enabled"
    DISABLED = "disabled"
    REPORT_ONLY = "enabledForReportingButNotEnforced"


@dataclass
class SignInContext:
    """Represents a user sign-in attempt to evaluate against policies."""

    user_id: str
    user_groups: list[str] = field(default_factory=list)
    app_id: str = ""
    user_risk: RiskLevel = RiskLevel.NONE
    sign_in_risk: RiskLevel = RiskLevel.NONE
    device_compliance: DeviceComplianceState = DeviceComplianceState.UNKNOWN
    location_trusted: bool = True
    platform: str = "Windows"
    is_privileged_role: bool = False
    mfa_satisfied: bool = False


@dataclass
class PolicyConditions:
    """Conditions that must be met for a policy to apply."""

    included_groups: list[str] = field(default_factory=list)  # empty = all users
    excluded_groups: list[str] = field(default_factory=list)
    included_apps: list[str] = field(default_factory=list)   # empty = all apps
    min_user_risk: Optional[RiskLevel] = None
    min_sign_in_risk: Optional[RiskLevel] = None
    require_trusted_location: bool = False
    included_platforms: list[str] = field(default_factory=list)
    privileged_roles_only: bool = False


@dataclass
class ConditionalAccessPolicy:
    """A single Conditional Access policy definition."""

    policy_id: str
    display_name: str
    state: PolicyState
    conditions: PolicyConditions
    grant_controls: list[GrantControl] = field(default_factory=list)
    # If True, ALL grant controls required; if False, ANY grant control satisfies
    require_all_controls: bool = False

    def applies_to(self, ctx: SignInContext) -> bool:
        """Check if this policy's conditions are met by the sign-in context."""
        if self.state == PolicyState.DISABLED:
            return False

        cond = self.conditions

        # Privileged roles filter
        if cond.privileged_roles_only and not ctx.is_privileged_role:
            return False

        # Group inclusion (empty = all users)
        if cond.included_groups:
            if not any(g in ctx.user_groups for g in cond.included_groups):
                return False

        # Group exclusion
        if any(g in ctx.user_groups for g in cond.excluded_groups):
            return False

        # App inclusion (empty = all apps)
        if cond.included_apps and ctx.app_id not in cond.included_apps:
            return False

        # Risk conditions
        _risk_order = [r.value for r in RiskLevel]
        if cond.min_user_risk is not None:
            if _risk_order.index(ctx.user_risk.value) < _risk_order.index(
                cond.min_user_risk.value
            ):
                return False

        if cond.min_sign_in_risk is not None:
            if _risk_order.index(ctx.sign_in_risk.value) < _risk_order.index(
                cond.min_sign_in_risk.value
            ):
                return False

        # Location
        if cond.require_trusted_location and not ctx.location_trusted:
            return False

        # Platform
        if cond.included_platforms and ctx.platform not in cond.included_platforms:
            return False

        return True

    def evaluate(self, ctx: SignInContext) -> dict:
        """
        Evaluate the policy against a sign-in context.
        Returns: {applies, decision, controls_required, satisfied}
        """
        applies = self.applies_to(ctx)
        if not applies:
            return {
                "policy_id": self.policy_id,
                "applies": False,
                "decision": "not_applicable",
                "controls_required": [],
                "satisfied": True,
            }

        if GrantControl.BLOCK_ACCESS in self.grant_controls:
            return {
                "policy_id": self.policy_id,
                "applies": True,
                "decision": "block",
                "controls_required": [GrantControl.BLOCK_ACCESS.value],
                "satisfied": False,
            }

        # Check grant controls
        required = [c for c in self.grant_controls if c != GrantControl.BLOCK_ACCESS]
        satisfied_controls = []

        mfa_ok = ctx.mfa_satisfied
        compliant_ok = ctx.device_compliance == DeviceComplianceState.COMPLIANT

        control_results = {
            GrantControl.REQUIRE_MFA: mfa_ok,
            GrantControl.REQUIRE_COMPLIANT_DEVICE: compliant_ok,
            GrantControl.REQUIRE_HYBRID_AD_JOIN: compliant_ok,  # simplified
        }

        for ctrl in required:
            if control_results.get(ctrl, False):
                satisfied_controls.append(ctrl)

        if self.require_all_controls:
            all_satisfied = len(satisfied_controls) == len(required)
        else:
            all_satisfied = len(required) == 0 or len(satisfied_controls) > 0

        decision = "grant" if all_satisfied else "block_pending_controls"
        if self.state == PolicyState.REPORT_ONLY:
            decision = f"report_only:{decision}"

        return {
            "policy_id": self.policy_id,
            "applies": True,
            "decision": decision,
            "controls_required": [c.value for c in required],
            "satisfied": all_satisfied,
        }


class ConditionalAccessEngine:
    """
    Evaluates a sign-in context against a set of Conditional Access policies.
    Implements AND-across-applicable-policies logic: all applicable policies
    must be satisfied for access to be granted.
    """

    def __init__(self) -> None:
        self._policies: dict[str, ConditionalAccessPolicy] = {}

    def add_policy(self, policy: ConditionalAccessPolicy) -> None:
        self._policies[policy.policy_id] = policy

    def remove_policy(self, policy_id: str) -> bool:
        if policy_id in self._policies:
            del self._policies[policy_id]
            return True
        return False

    def evaluate_access(self, ctx: SignInContext) -> dict:
        """
        Evaluate access for a sign-in context.
        Access is granted only if ALL applicable policies are satisfied.
        """
        results = [p.evaluate(ctx) for p in self._policies.values()]
        applicable = [r for r in results if r["applies"]]

        if not applicable:
            return {
                "access": "grant",
                "reason": "no_applicable_policies",
                "policy_results": results,
            }

        blocking = [r for r in applicable if "block" in r["decision"]]
        if blocking:
            return {
                "access": "block",
                "reason": "policy_block",
                "blocking_policies": [r["policy_id"] for r in blocking],
                "policy_results": results,
            }

        return {
            "access": "grant",
            "reason": "all_policies_satisfied",
            "policy_results": results,
        }

    def get_policies_summary(self) -> list[dict]:
        return [
            {
                "policy_id": p.policy_id,
                "display_name": p.display_name,
                "state": p.state.value,
                "grant_controls": [c.value for c in p.grant_controls],
            }
            for p in self._policies.values()
        ]
