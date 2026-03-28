"""Tests for Entra ID Conditional Access Policy Engine."""

import pytest

from conditional_access.policy_engine import (
    ConditionalAccessEngine,
    ConditionalAccessPolicy,
    DeviceComplianceState,
    GrantControl,
    PolicyConditions,
    PolicyState,
    RiskLevel,
    SignInContext,
)


# ------------------------------------------------------------------ #
# Helper factories
# ------------------------------------------------------------------ #

def mfa_policy(
    state: PolicyState = PolicyState.ENABLED,
    groups: list[str] | None = None,
) -> ConditionalAccessPolicy:
    return ConditionalAccessPolicy(
        policy_id="pol-mfa-all",
        display_name="Require MFA for All Users",
        state=state,
        conditions=PolicyConditions(
            included_groups=groups or [],
        ),
        grant_controls=[GrantControl.REQUIRE_MFA],
        require_all_controls=True,
    )


def high_risk_block_policy() -> ConditionalAccessPolicy:
    return ConditionalAccessPolicy(
        policy_id="pol-high-risk-block",
        display_name="Block High Risk Sign-Ins",
        state=PolicyState.ENABLED,
        conditions=PolicyConditions(
            min_sign_in_risk=RiskLevel.HIGH,
        ),
        grant_controls=[GrantControl.BLOCK_ACCESS],
    )


def privileged_mfa_policy() -> ConditionalAccessPolicy:
    return ConditionalAccessPolicy(
        policy_id="pol-priv-mfa",
        display_name="Require MFA for Privileged Roles",
        state=PolicyState.ENABLED,
        conditions=PolicyConditions(
            privileged_roles_only=True,
        ),
        grant_controls=[GrantControl.REQUIRE_MFA, GrantControl.REQUIRE_COMPLIANT_DEVICE],
        require_all_controls=True,
    )


def standard_ctx(mfa_satisfied: bool = True) -> SignInContext:
    return SignInContext(
        user_id="user-001",
        user_groups=["AllUsers"],
        app_id="app-office365",
        mfa_satisfied=mfa_satisfied,
        device_compliance=DeviceComplianceState.COMPLIANT,
    )


# ------------------------------------------------------------------ #
# Policy application logic
# ------------------------------------------------------------------ #

class TestPolicyAppliesTo:
    def test_disabled_policy_does_not_apply(self):
        policy = mfa_policy(state=PolicyState.DISABLED)
        ctx = standard_ctx()
        assert not policy.applies_to(ctx)

    def test_enabled_policy_applies_to_all(self):
        policy = mfa_policy()
        ctx = standard_ctx()
        assert policy.applies_to(ctx)

    def test_group_filter_applies_when_in_group(self):
        policy = mfa_policy(groups=["Admins"])
        ctx = SignInContext(
            user_id="admin-001",
            user_groups=["Admins"],
            mfa_satisfied=True,
        )
        assert policy.applies_to(ctx)

    def test_group_filter_does_not_apply_when_not_in_group(self):
        policy = mfa_policy(groups=["Admins"])
        ctx = SignInContext(
            user_id="user-002",
            user_groups=["StandardUsers"],
            mfa_satisfied=True,
        )
        assert not policy.applies_to(ctx)

    def test_excluded_group_skips_policy(self):
        policy = ConditionalAccessPolicy(
            policy_id="pol-excl",
            display_name="MFA except breakglass",
            state=PolicyState.ENABLED,
            conditions=PolicyConditions(
                excluded_groups=["BreakGlass"],
            ),
            grant_controls=[GrantControl.REQUIRE_MFA],
        )
        ctx = SignInContext(
            user_id="bg-001",
            user_groups=["BreakGlass"],
            mfa_satisfied=False,
        )
        assert not policy.applies_to(ctx)

    def test_risk_condition_filters_low_risk(self):
        policy = high_risk_block_policy()
        ctx = SignInContext(
            user_id="user-003",
            sign_in_risk=RiskLevel.LOW,
            mfa_satisfied=True,
        )
        assert not policy.applies_to(ctx)

    def test_risk_condition_applies_to_high_risk(self):
        policy = high_risk_block_policy()
        ctx = SignInContext(
            user_id="user-003",
            sign_in_risk=RiskLevel.HIGH,
            mfa_satisfied=True,
        )
        assert policy.applies_to(ctx)

    def test_privileged_only_filter(self):
        policy = privileged_mfa_policy()
        regular = SignInContext(user_id="u-001", is_privileged_role=False, mfa_satisfied=True)
        priv = SignInContext(user_id="u-002", is_privileged_role=True, mfa_satisfied=True)
        assert not policy.applies_to(regular)
        assert policy.applies_to(priv)


# ------------------------------------------------------------------ #
# Policy evaluate
# ------------------------------------------------------------------ #

class TestPolicyEvaluate:
    def test_block_policy_blocks_access(self):
        policy = high_risk_block_policy()
        ctx = SignInContext(user_id="u-001", sign_in_risk=RiskLevel.HIGH)
        result = policy.evaluate(ctx)
        assert result["decision"] == "block"
        assert not result["satisfied"]

    def test_mfa_satisfied_grants_access(self):
        policy = mfa_policy()
        ctx = standard_ctx(mfa_satisfied=True)
        result = policy.evaluate(ctx)
        assert "grant" in result["decision"]
        assert result["satisfied"]

    def test_mfa_not_satisfied_blocks_access(self):
        policy = mfa_policy()
        ctx = standard_ctx(mfa_satisfied=False)
        result = policy.evaluate(ctx)
        assert result["decision"] == "block_pending_controls"
        assert not result["satisfied"]

    def test_not_applicable_returns_satisfied_true(self):
        policy = mfa_policy(groups=["Admins"])
        ctx = SignInContext(user_id="u-001", user_groups=["Users"], mfa_satisfied=False)
        result = policy.evaluate(ctx)
        assert not result["applies"]
        assert result["satisfied"]

    def test_report_only_prefixes_decision(self):
        policy = mfa_policy(state=PolicyState.REPORT_ONLY)
        ctx = standard_ctx(mfa_satisfied=False)
        result = policy.evaluate(ctx)
        assert result["decision"].startswith("report_only:")

    def test_require_all_controls_both_satisfied(self):
        policy = privileged_mfa_policy()
        ctx = SignInContext(
            user_id="admin-001",
            is_privileged_role=True,
            mfa_satisfied=True,
            device_compliance=DeviceComplianceState.COMPLIANT,
        )
        result = policy.evaluate(ctx)
        assert result["satisfied"]

    def test_require_all_controls_one_missing(self):
        policy = privileged_mfa_policy()
        ctx = SignInContext(
            user_id="admin-001",
            is_privileged_role=True,
            mfa_satisfied=True,
            device_compliance=DeviceComplianceState.NON_COMPLIANT,
        )
        result = policy.evaluate(ctx)
        assert not result["satisfied"]


# ------------------------------------------------------------------ #
# Engine (multi-policy)
# ------------------------------------------------------------------ #

class TestConditionalAccessEngine:
    def _make_engine(self) -> ConditionalAccessEngine:
        engine = ConditionalAccessEngine()
        engine.add_policy(mfa_policy())
        return engine

    def test_access_granted_when_mfa_satisfied(self):
        engine = self._make_engine()
        ctx = standard_ctx(mfa_satisfied=True)
        result = engine.evaluate_access(ctx)
        assert result["access"] == "grant"

    def test_access_blocked_when_mfa_not_satisfied(self):
        engine = self._make_engine()
        ctx = standard_ctx(mfa_satisfied=False)
        result = engine.evaluate_access(ctx)
        assert result["access"] == "block"

    def test_no_policies_grants_access(self):
        engine = ConditionalAccessEngine()
        ctx = standard_ctx()
        result = engine.evaluate_access(ctx)
        assert result["access"] == "grant"
        assert result["reason"] == "no_applicable_policies"

    def test_block_policy_blocks_even_with_mfa(self):
        engine = ConditionalAccessEngine()
        engine.add_policy(high_risk_block_policy())
        ctx = SignInContext(
            user_id="u-001",
            sign_in_risk=RiskLevel.HIGH,
            mfa_satisfied=True,
        )
        result = engine.evaluate_access(ctx)
        assert result["access"] == "block"

    def test_remove_policy(self):
        engine = self._make_engine()
        assert engine.remove_policy("pol-mfa-all") is True
        ctx = standard_ctx(mfa_satisfied=False)
        result = engine.evaluate_access(ctx)
        assert result["access"] == "grant"

    def test_remove_nonexistent_policy_returns_false(self):
        engine = self._make_engine()
        assert engine.remove_policy("pol-nonexistent") is False

    def test_policies_summary(self):
        engine = self._make_engine()
        summary = engine.get_policies_summary()
        assert len(summary) == 1
        assert summary[0]["policy_id"] == "pol-mfa-all"

    def test_multiple_policies_all_must_pass(self):
        engine = ConditionalAccessEngine()
        engine.add_policy(mfa_policy())
        engine.add_policy(privileged_mfa_policy())
        # Privileged user — MFA satisfied, compliant device
        ctx = SignInContext(
            user_id="admin-001",
            is_privileged_role=True,
            mfa_satisfied=True,
            device_compliance=DeviceComplianceState.COMPLIANT,
        )
        result = engine.evaluate_access(ctx)
        assert result["access"] == "grant"
