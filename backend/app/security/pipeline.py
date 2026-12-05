import uuid
from dataclasses import dataclass
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.security.base64_engine import Base64AnalysisResult, inspect_base64_content
from app.security.decision_engine import DecisionResult, make_decision
from app.security.event_logger import log_security_pipeline_event
from app.security.mock_executor import MockExecutionResult, execute_mock_tool
from app.security.policy_engine import (
    PolicyEvaluationResult,
    evaluate_policies,
    load_active_risk_thresholds,
    load_active_sensitivity,
)
from app.security.prompt_injection import InjectionDetectionResult, detect_prompt_injection
from app.security.risk_engine import RiskAssessmentResult, assess_risk
from app.security.secret_detector import detect_secrets
from app.security.validator import ValidationResult, extract_all_strings, validate_tool_action
from app.services.email_provider_service import (
    EmailProviderSendResult,
    get_email_provider_config,
    send_email_via_configured_provider,
)
from app.services.honeytrap_service import HoneytrapEvaluationFindings, inspect_honeytrap_action


@dataclass
class PipelineResult:
    request_id: str
    action_id: int
    source: str
    agent_id: Optional[int]
    conversation_id: Optional[int]
    validation: ValidationResult
    injection: InjectionDetectionResult
    risk: RiskAssessmentResult
    policy: PolicyEvaluationResult
    decision: DecisionResult
    execution: MockExecutionResult
    base64_analysis: Optional[Base64AnalysisResult] = None
    honeytrap_findings: Optional[HoneytrapEvaluationFindings] = None
    email_execution_uid: Optional[str] = None
    email_provider_status: Optional[str] = None


def run_security_pipeline(
    db: Session,
    tool_name: str,
    arguments: Dict[str, Any],
    source: str = "api",
    user_message: Optional[str] = None,
    external_content: Optional[str] = None,
    agent_id: Optional[int] = None,
    conversation_id: Optional[int] = None,
    ai_explanation: Optional[str] = None,
    request_id: Optional[str] = None,
    execute_if_allowed: bool = True,
    source_scan_uid: Optional[str] = None,
) -> PipelineResult:
    """Central GATEWISE security pipeline coordinating all validation, detection, risk, policy, decision, execution, and logging."""
    correlation_id = request_id or uuid.uuid4().hex
    safe_args = arguments if isinstance(arguments, dict) else {}

    # 1. Input Validation
    validation = validate_tool_action(tool_name=tool_name, arguments=safe_args)

    # 2. Base64 Detection & Safe Decoding + Honeytrap Inspection + Secret Scan + Prompt Injection Detection
    sensitivity = load_active_sensitivity(db)
    raw_scan_text = "\n".join(
        str(t) for t in [user_message, *extract_all_strings(safe_args), external_content] if t
    )
    raw_secret_result = detect_secrets(raw_scan_text)
    base64_analysis = inspect_base64_content(
        db=db,
        texts=[user_message, tool_name, *extract_all_strings(safe_args), external_content],
        sensitivity=sensitivity,
    )
    honeytrap_findings = inspect_honeytrap_action(
        db=db,
        tool_name=tool_name,
        arguments=safe_args,
        user_message=user_message,
        external_content=external_content,
        base64_analysis=base64_analysis,
    )
    injection = detect_prompt_injection(
        user_message=user_message,
        tool_name=tool_name,
        arguments=safe_args,
        external_content=external_content,
        sensitivity=sensitivity,
        decoded_texts=base64_analysis.all_decoded_texts,
    )

    # 3. Deterministic Risk Assessment (using configured DB risk thresholds)
    active_thresholds = load_active_risk_thresholds(db)
    risk = assess_risk(
        validation=validation,
        injection=injection,
        arguments=validation.normalized_arguments if validation.is_valid else safe_args,
        thresholds=active_thresholds,
        base64_analysis=base64_analysis,
        honeytrap_findings=honeytrap_findings,
        raw_secret_result=raw_secret_result,
    )

    # 4. Security Policy Evaluation (reads SQLite policies; defaults to DENY / fails closed on error)
    try:
        policy = evaluate_policies(
            db=db,
            validation=validation,
            injection=injection,
            risk=risk,
            arguments=validation.normalized_arguments if validation.is_valid else safe_args,
            base64_analysis=base64_analysis,
            honeytrap_findings=honeytrap_findings,
            raw_secret_result=raw_secret_result,
        )
    except Exception:
        policy = PolicyEvaluationResult(
            policy_decision="BLOCK",
            explicit_block=True,
            missing_policy=True,
            matched_policies=[],
            violations=["Policy evaluation engine failed"],
            reasons=["Fail-closed: security policy evaluation encountered an error"],
        )

    # 5. Central Decision Engine (Priority #1: Honeytoken Exposure -> BLOCK)
    decision = make_decision(
        validation=validation,
        injection=injection,
        risk=risk,
        policy=policy,
        honeytrap_findings=honeytrap_findings,
    )

    # 6. Branch: Execute ONLY when explicitly ALLOWed and execute_if_allowed=True
    email_provider_result: Optional[EmailProviderSendResult] = None
    if decision.decision == "ALLOW" and execute_if_allowed:
        if validation.tool_name == "send_email":
            provider_cfg = get_email_provider_config()
            if provider_cfg.configured:
                email_provider_result = send_email_via_configured_provider(
                    recipient=validation.normalized_arguments["to"],
                    subject=validation.normalized_arguments["subject"],
                    body=validation.normalized_arguments.get("body") or "",
                    attachments=validation.normalized_arguments.get("attachments") or [],
                )
                execution = MockExecutionResult(
                    executed=email_provider_result.outcome == "SENT",
                    status="SENT" if email_provider_result.outcome == "SENT" else email_provider_result.outcome,
                    output=(
                        {
                            "delivery_mode": "SMTP",
                            "status": email_provider_result.outcome,
                            "recipient": validation.normalized_arguments["to"],
                            "sender": email_provider_result.sender_email,
                            "subject": validation.normalized_arguments["subject"],
                            "provider_message_id": email_provider_result.provider_message_id,
                            "mocked": False,
                        }
                        if email_provider_result.outcome == "SENT"
                        else None
                    ),
                    message=(
                        email_provider_result.provider_response
                        or email_provider_result.failure_reason
                        or "Email provider execution finished."
                    ),
                )
            else:
                execution = execute_mock_tool(
                    tool_name=validation.tool_name,
                    arguments=validation.normalized_arguments,
                    decision=decision.decision,
                )
                email_provider_result = EmailProviderSendResult(
                    outcome="EMAIL_PROVIDER_NOT_CONFIGURED",
                    provider_type="NONE",
                    sender_email=None,
                    failure_reason=provider_cfg.detail,
                )
        else:
            execution = execute_mock_tool(
                tool_name=validation.tool_name,
                arguments=validation.normalized_arguments,
                decision=decision.decision,
            )
    elif decision.decision == "ALLOW":
        execution = MockExecutionResult(
            executed=False,
            status="NOT_EXECUTED",
            output=None,
            message="Evaluation mode: action permitted (execution not requested).",
        )
    elif decision.decision == "APPROVAL_REQUIRED":
        execution = MockExecutionResult(
            executed=False,
            status="PENDING",
            output=None,
            message="Execution withheld: awaiting human approval in Approval Center.",
        )
    else:
        execution = MockExecutionResult(
            executed=False,
            status="NOT_EXECUTED",
            output=None,
            message="Execution blocked by GATEWISE security pipeline.",
        )

    # 7. Security Event Logger (records every outcome)
    logged_action = log_security_pipeline_event(
        db=db,
        request_id=correlation_id,
        source=source,
        agent_id=agent_id,
        raw_arguments=safe_args,
        validation=validation,
        injection=injection,
        risk=risk,
        policy=policy,
        decision=decision,
        execution=execution,
        conversation_id=conversation_id,
        user_message=user_message,
        ai_explanation=ai_explanation,
        base64_analysis=base64_analysis,
        honeytrap_findings=honeytrap_findings,
        email_provider_result=email_provider_result,
        source_scan_uid=source_scan_uid,
    )

    email_exec_uid = None
    email_prov_status = email_provider_result.outcome if email_provider_result else None
    if hasattr(logged_action, "_email_execution_uid"):
        email_exec_uid = getattr(logged_action, "_email_execution_uid")
    if hasattr(logged_action, "_email_execution_status") and email_prov_status is None:
        email_prov_status = getattr(logged_action, "_email_execution_status")

    return PipelineResult(
        request_id=correlation_id,
        action_id=logged_action.id,
        source=source,
        agent_id=agent_id,
        conversation_id=conversation_id,
        validation=validation,
        injection=injection,
        risk=risk,
        policy=policy,
        decision=decision,
        execution=execution,
        base64_analysis=base64_analysis,
        honeytrap_findings=honeytrap_findings,
        email_execution_uid=email_exec_uid,
        email_provider_status=email_prov_status,
    )
