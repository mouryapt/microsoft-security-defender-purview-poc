# Microsoft Security Engineer POC — Defender for Cloud / PurView / Entra ID

Hands-on proof-of-concept demonstrating Microsoft security engineering delivery across Defender for Cloud Secure Score management, Entra ID Conditional Access policy enforcement, PurView DLP sensitivity label classification, and ISO 27001 / SOC 2 / GDPR / NIS2 compliance control assessment — built for regulated M365 and Azure environments.

## Modules

### `defender_cloud/` — Secure Score Manager
Simulates Defender for Cloud Secure Score tracking and remediation:
- Ingests security recommendations across compute, identity, storage, and networking categories
- Tracks remediation progress per control and recommendation
- Computes Secure Score as `current_score / max_score * 100`
- Reports unhealthy recommendations by severity (HIGH/MEDIUM/LOW) and resource category
- Models the workflow used to improve Secure Score from **42% to 87%** across 180+ recommendations

### `conditional_access/` — Policy Engine
Models Entra ID Conditional Access policy evaluation:
- Conditions: user groups, app targeting, user risk, sign-in risk, device compliance, trusted location, platform
- Grant controls: MFA, compliant device, hybrid AD join, block access
- AND-across-applicable-policies logic: all applicable policies must pass for access to be granted
- Report-only mode, excluded groups (break-glass), privileged-role-only policies
- Mirrors policy deployment across **500+ identity estate** with PIM time-bound activations

### `purview_dlp/` — Sensitivity Label Classifier
Implements a 5-tier sensitivity label framework with DLP policy enforcement:
- **Five tiers**: Public → Internal → Confidential → Highly Confidential → Restricted
- Auto-labelling from content patterns (NI numbers, passport, bank account, PII markers)
- Highest-tier-wins when multiple labels match
- DLP policies: block external share for Confidential+, block all for Highly Confidential+
- Insider risk score aggregation with 100-point cap and high-risk user detection
- Models GDPR-compliant data classification deployed across M365 workloads

### `compliance/` — Compliance Framework Assessor
Tracks control implementation across ISO 27001, SOC 2, GDPR, and NIS2:
- Control status lifecycle: Not Implemented → Partially Implemented → Implemented → Evidenced
- Evidence artifact collection (config exports, screenshots, audit logs, policy documents)
- Framework-scoped compliance scoring: Evidenced=100%, Implemented=75%, Partial=50%
- Audit readiness check: all controls must be Evidenced (not just Implemented)
- Critical control gap identification for surveillance audit cycles

## Test Coverage

```
85 tests — 100% passing

defender_cloud/   — 24 tests (Secure Score computation, remediation, reporting)
conditional_access/ — 29 tests (policy apply conditions, grant controls, multi-policy engine)
purview_dlp/      — 22 tests (auto-labelling, DLP evaluation, insider risk, summary)
compliance/       — 30 tests (control status, framework scoring, audit readiness, summary)
```

## Running Tests

```bash
pip install pytest
pytest tests/ -v
```

## Architecture

```
microsoft-security-defender-purview-poc/
├── defender_cloud/
│   └── secure_score_manager.py   # Secure Score tracking & remediation
├── conditional_access/
│   └── policy_engine.py          # CA policy conditions & grant control evaluation
├── purview_dlp/
│   └── sensitivity_classifier.py # 5-tier labelling, DLP enforcement, insider risk
├── compliance/
│   └── compliance_framework.py   # ISO 27001 / SOC 2 / GDPR / NIS2 control assessor
└── tests/
    ├── conftest.py
    ├── test_secure_score.py
    ├── test_conditional_access.py
    ├── test_purview_dlp.py
    └── test_compliance.py
```

## Key Scenarios Demonstrated

- Defender for Cloud Secure Score improvement from baseline to 87%+ via systematic recommendation remediation
- Conditional Access MFA enforcement, risk-based blocking, and privileged-role gating for a 500+ user estate
- PurView auto-labelling of regulated data (PII, financial records) with GDPR-compliant DLP controls
- ISO 27001 / NIS2 audit readiness scoring with critical control gap identification and evidence tracking
