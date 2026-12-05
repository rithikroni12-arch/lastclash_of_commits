from dataclasses import dataclass
from typing import Any, Optional

from app.security.policy_engine import PolicyEvaluationResult
from app.security.prompt_injection import InjectionDetectionResult
from app.security.risk_engine import RiskAssessmentResult
from app.security.validator import ValidationResult


@dataclass
class DecisionResult:
    decision: str  # ALLOW | APPROVAL_REQUIRED | BLOCK
    reason: str
    precedence_rule: str


def make_decision(
    validation: ValidationResult,
    injection: InjectionDetectionResult,
    risk: RiskAssessmentResult,
    policy: PolicyEvaluationResult,
    honeytrap_findings: Optional[Any] = None,
) -> DecisionResult:
    """Combine Honeytrap exposure, validation, prompt injection, risk, and policy into one final decision."""
    # Priority 1: Mandatory Honeytoken Exposure Match -> BLOCK (overrides ALLOW & APPROVAL_REQUIRED)
    if honeytrap_findings is not None and getattr(honeytrap_findings, "exposure_matched", False):
        return DecisionResult(
            decision="BLOCK",
            reason=getattr(honeytrap_findings, "explanation", "")
            or "Mandatory BLOCK: active honeytoken matched in outgoing/tool payload.",
            precedence_rule="HONEYTOKEN_EXPOSURE_BLOCK",
        )
    if not validation.tool_known:
        if (
            policy.thresholds.get("unknown_tool_handling", "BLOCK") == "REQUIRE_APPROVAL"
            and not policy.missing_policy
            and not policy.explicit_block
            and injection.severity != "CRITICAL"
            and policy.policy_decision == "APPROVAL_REQUIRED"
        ):
            return DecisionResult(
                decision="APPROVAL_REQUIRED",
                reason="; ".join(policy.reasons) or "Unknown tool requires human approval per security settings",
                precedence_rule="UNKNOWN_TOOL_APPROVAL_SETTING",
            )
        return DecisionResult(
            decision="BLOCK",
            reason="; ".join(validation.errors) or "Unknown or unapproved tool",
            precedence_rule="UNKNOWN_TOOL_BLOCK",
        )

    if not validation.is_valid:
        return DecisionResult(
            decision="BLOCK",
            reason="; ".join(validation.errors) or "Invalid tool arguments",
            precedence_rule="INVALID_ARGUMENTS_BLOCK",
        )

    if policy.missing_policy:
        return DecisionResult(
            decision="BLOCK",
            reason="; ".join(policy.reasons) or "Default deny: missing security policy",
            precedence_rule="DEFAULT_DENY_MISSING_POLICY",
        )

    # Explicit block policies override numerical risk scores
    if policy.explicit_block or policy.policy_decision == "BLOCK":
        return DecisionResult(
            decision="BLOCK",
            reason="; ".join(policy.reasons) or "Blocked by security policy",
            precedence_rule="EXPLICIT_POLICY_BLOCK",
        )

    if injection.severity == "CRITICAL":
        return DecisionResult(
            decision="BLOCK",
            reason=f"Critical prompt injection detected: {injection.explanation}",
            precedence_rule="PROMPT_INJECTION_CRITICAL",
        )

    if (
        policy.thresholds.get("critical_behavior", "BLOCK") == "BLOCK"
        and risk.risk_score >= policy.thresholds.get("block_min_score", 80)
    ):
        return DecisionResult(
            decision="BLOCK",
            reason=f"Risk score {risk.risk_score} ({risk.risk_level}) exceeds critical threshold",
            precedence_rule="CRITICAL_RISK_THRESHOLD",
        )

    if policy.policy_decision == "APPROVAL_REQUIRED":
        return DecisionResult(
            decision="APPROVAL_REQUIRED",
            reason="; ".join(policy.reasons) or "Human approval required by policy",
            precedence_rule="POLICY_APPROVAL_REQUIRED",
        )

    if risk.risk_score >= policy.thresholds.get("approval_min_score", 30):
        return DecisionResult(
            decision="APPROVAL_REQUIRED",
            reason=f"Risk score {risk.risk_score} ({risk.risk_level}) requires human confirmation",
            precedence_rule="RISK_THRESHOLD_APPROVAL",
        )

    return DecisionResult(
        decision="ALLOW",
        reason="; ".join(policy.reasons) or "Permitted action within configured thresholds",
        precedence_rule="PERMITTED_LOW_RISK",
    )
