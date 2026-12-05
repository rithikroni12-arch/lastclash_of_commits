from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, status
from sqlalchemy import desc, or_, update
from sqlalchemy.orm import Session

from app.models.action import ToolAction
from app.models.approval import Approval
from app.models.audit import AuditLog
from app.models.conversation import Conversation
from app.models.email_execution import EmailExecution
from app.models.message import Message
from app.models.security_event import SecurityEvent
from app.models.user import User
from app.routes.ai import seed_default_workspace
from app.schemas.approval import (
    ApprovalActionOutcomeResponse,
    ApprovalDetailResponse,
    ApprovalHistoryEvent,
    ApprovalHistoryResponse,
    ApprovalListResponse,
    ApprovalStatsResponse,
    ApprovalSummaryItem,
)
from app.security.base64_engine import inspect_base64_content
from app.security.decision_engine import make_decision
from app.security.mock_executor import execute_mock_tool
from app.security.policy_engine import (
    evaluate_policies,
    load_active_risk_thresholds,
    load_active_sensitivity,
)
from app.security.prompt_injection import detect_prompt_injection
from app.security.risk_engine import assess_risk
from app.security.secret_detector import detect_secrets
from app.security.validator import extract_all_strings, redact_sensitive_data, validate_tool_action
from app.services.audit_service import log_audit_event
from app.services.email_service import (
    dispatch_verified_email_execution,
    to_email_execution_response,
    verify_email_payload_integrity,
)
from app.services.honeytrap_service import inspect_honeytrap_action, persist_honeytrap_records

ALLOWED_REVIEWER_ROLES = {"ADMIN", "REVIEWER", "SECURITY_OFFICER"}


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _is_expired(approval: Approval, now: datetime) -> bool:
    exp = _ensure_utc(approval.expires_at)
    return exp is not None and exp <= now


def resolve_reviewer(db: Session, x_user_id: Optional[str]) -> User:
    """
    Resolve and authorize the human reviewer.

    NOTE: When X-User-Id is omitted, falls back to the seeded default ADMIN operator
    for controlled hackathon/MVP demo usage only (not production authorization).
    """
    if x_user_id is not None:
        try:
            uid = int(x_user_id)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid X-User-Id header.",
            ) from exc
        user = db.get(User, uid)
        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Reviewer user not found or inactive.",
            )
    else:
        user = db.query(User).filter(User.is_active.is_(True)).order_by(User.id.asc()).first()
        if user is None:
            user, _ = seed_default_workspace(db)

    if (user.role or "").upper() not in ALLOWED_REVIEWER_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is not authorized to review security approval requests.",
        )
    return user


def _append_audit(
    db: Session,
    action: ToolAction,
    event_type: str,
    decision: str,
    details: str,
    execution_status: str,
    user_id: Optional[int] = None,
    approval_id: Optional[int] = None,
    conversation_id: Optional[int] = None,
    severity: Optional[str] = None,
    source: Optional[str] = None,
) -> None:
    if event_type.startswith("SECURITY_"):
        category = "SECURITY"
    elif event_type.startswith("EXECUTION_") or event_type.startswith("TOOL_EXECUTION_"):
        category = "EXECUTION"
    else:
        category = "APPROVAL"

    resolved_sev = severity or (
        "HIGH" if event_type in ("SECURITY_REVALIDATION_FAILED", "EXECUTION_FAILED") else "INFO"
    )
    if event_type in ("APPROVAL_GRANTED", "APPROVAL_REJECTED", "APPROVAL_EXPIRED"):
        resolved_sev = action.risk_level

    log_audit_event(
        db=db,
        event_type=event_type,
        event_category=category,
        severity=resolved_sev,
        description=details,
        request_id=action.request_id,
        action_id=action.id,
        approval_id=approval_id if approval_id is not None else (action.approval.id if action.approval else None),
        conversation_id=conversation_id if conversation_id is not None else (action.approval.conversation_id if action.approval else None),
        user_id=user_id,
        source=source or action.source or "approval_center",
        tool_name=action.tool_name,
        resource=action.resource,
        risk_score=int(round(action.risk_score)),
        risk_level=action.risk_level,
        decision=decision,
        execution_status=execution_status,
    )


def _append_conversation_update(
    db: Session,
    conversation_id: Optional[int],
    content: str,
    tool_name: Optional[str] = None,
    arguments: Optional[Dict[str, Any]] = None,
) -> None:
    if conversation_id is None:
        return
    conv = db.get(Conversation, conversation_id)
    if conv is None:
        return
    db.add(
        Message(
            conversation_id=conv.id,
            role="ASSISTANT",
            content=content,
            tool_name=tool_name,
            tool_arguments_json=redact_sensitive_data(arguments or {}),
        )
    )
    conv.updated_at = datetime.now(timezone.utc)


def _find_email_execution(db: Session, approval: Approval, action: ToolAction) -> Optional[EmailExecution]:
    row = (
        db.query(EmailExecution)
        .filter(EmailExecution.approval_id == approval.id)
        .order_by(desc(EmailExecution.id))
        .first()
    )
    if row is None:
        row = (
            db.query(EmailExecution)
            .filter(EmailExecution.action_id == action.id)
            .order_by(desc(EmailExecution.id))
            .first()
        )
    return row


def _expire_if_needed(db: Session, approval: Approval, action: ToolAction) -> bool:
    now = datetime.now(timezone.utc)
    if approval.status == "PENDING" and _is_expired(approval, now):
        res = db.execute(
            update(Approval)
            .where(Approval.id == approval.id, Approval.status == "PENDING")
            .values(status="EXPIRED", reviewed_at=now)
        )
        if res.rowcount == 1:
            action.execution_status = "NOT_EXECUTED"
            email_exec = _find_email_execution(db, approval, action)
            if email_exec is not None:
                email_exec.approval_status = "EXPIRED"
                email_exec.execution_status = "BLOCKED"
                email_exec.failure_reason = "Pending approval request expired before human review."
            sec_ev = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.action_id == action.id)
                .order_by(SecurityEvent.id.desc())
                .first()
            )
            if sec_ev:
                sec_ev.status = "BLOCKED"
            _append_audit(
                db=db,
                action=action,
                event_type="APPROVAL_EXPIRED",
                decision="BLOCK",
                details="Pending approval request expired before human review.",
                execution_status="NOT_EXECUTED",
            )
            _append_conversation_update(
                db=db,
                conversation_id=approval.conversation_id,
                content=f"Pending action '{action.tool_name}' expired without human approval and was not executed.",
                tool_name=action.tool_name,
                arguments=action.arguments_json,
            )
            db.commit()
            db.refresh(approval)
        return True
    return False


def _build_action_description(action: ToolAction) -> str:
    if action.resource:
        return f"{action.tool_name} -> {action.resource}"
    return action.tool_name


def _to_summary(db: Session, approval: Approval, action: ToolAction) -> ApprovalSummaryItem:
    email_exec = _find_email_execution(db, approval, action) if action.tool_name == "send_email" else None
    return ApprovalSummaryItem(
        id=approval.id,
        action_id=action.id,
        request_id=action.request_id,
        tool_name=action.tool_name,
        action_type=action.action_type,
        action_description=_build_action_description(action),
        resource=action.resource,
        requested_by=approval.requested_by,
        source=action.source,
        risk_score=int(round(action.risk_score)),
        risk_level=approval.risk_level,
        status=approval.status,
        reason=approval.reason,
        requested_at=approval.requested_at,
        reviewed_at=approval.reviewed_at,
        executed_at=approval.executed_at,
        expires_at=approval.expires_at,
        email_recipient=email_exec.original_recipient if email_exec else (
            (action.arguments_json or {}).get("to") if action.tool_name == "send_email" else None
        ),
        email_delivery_status=email_exec.execution_status if email_exec else None,
    )


def _to_detail(db: Session, approval: Approval, action: ToolAction) -> ApprovalDetailResponse:
    sec_ev = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.action_id == action.id)
        .order_by(SecurityEvent.id.desc())
        .first()
    )
    detected_content = sec_ev.detected_content if sec_ev and isinstance(sec_ev.detected_content, dict) else {}
    reviewer_name: Optional[str] = None
    if approval.reviewed_by:
        reviewer = db.get(User, approval.reviewed_by)
        if reviewer:
            reviewer_name = reviewer.full_name

    email_exec = _find_email_execution(db, approval, action) if action.tool_name == "send_email" else None

    return ApprovalDetailResponse(
        id=approval.id,
        action_id=action.id,
        conversation_id=approval.conversation_id,
        request_id=action.request_id,
        tool_name=action.tool_name,
        action_type=action.action_type,
        resource=action.resource,
        arguments=redact_sensitive_data(action.arguments_json or {}),
        user_message=approval.user_message,
        ai_explanation=approval.ai_explanation,
        requested_by=approval.requested_by,
        source=action.source,
        risk_score=int(round(action.risk_score)),
        risk_level=approval.risk_level,
        status=approval.status,
        decision_reason=approval.reason or action.decision_reason,
        injection_findings=detected_content.get("injection", {}),
        policy_evaluation=detected_content.get("policy", {}),
        reviewed_by=approval.reviewed_by,
        reviewer_name=reviewer_name,
        reviewer_comment=approval.reviewer_comment,
        requested_at=approval.requested_at,
        reviewed_at=approval.reviewed_at,
        executed_at=approval.executed_at,
        expires_at=approval.expires_at,
        execution_status=action.execution_status,
        execution_result=approval.execution_result_json,
        execution_error=approval.execution_error,
        payload_fingerprint=approval.payload_fingerprint or (email_exec.payload_fingerprint if email_exec else None),
        email_execution=to_email_execution_response(email_exec) if email_exec else None,
    )


def list_approvals(
    db: Session,
    status_filter: Optional[str] = None,
    risk_level: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> ApprovalListResponse:
    # Lazily expire overdue pending approvals
    pending_rows = db.query(Approval).filter(Approval.status == "PENDING").all()
    for row in pending_rows:
        if row.action is not None:
            _expire_if_needed(db, row, row.action)

    query = db.query(Approval).join(ToolAction, Approval.action_id == ToolAction.id)

    if status_filter and status_filter.upper() != "ALL":
        query = query.filter(Approval.status == status_filter.strip().upper())

    if risk_level and risk_level.upper() != "ALL":
        query = query.filter(Approval.risk_level == risk_level.strip().upper())

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        query = query.filter(
            or_(
                ToolAction.tool_name.ilike(pattern),
                ToolAction.request_id.ilike(pattern),
                ToolAction.resource.ilike(pattern),
                Approval.reason.ilike(pattern),
                Approval.user_message.ilike(pattern),
            )
        )

    total = query.count()
    rows = (
        query.order_by(desc(Approval.requested_at), desc(Approval.id))
        .offset(offset)
        .limit(limit)
        .all()
    )
    items = [_to_summary(db, app_row, app_row.action) for app_row in rows if app_row.action is not None]
    return ApprovalListResponse(total=total, count=len(items), items=items)


def get_approval_stats(db: Session) -> ApprovalStatsResponse:
    pending_rows = db.query(Approval).filter(Approval.status == "PENDING").all()
    for row in pending_rows:
        if row.action is not None:
            _expire_if_needed(db, row, row.action)

    return ApprovalStatsResponse(
        pending_count=db.query(Approval).filter(Approval.status == "PENDING").count(),
        approved_count=db.query(Approval).filter(Approval.status == "APPROVED").count(),
        rejected_count=db.query(Approval).filter(Approval.status == "REJECTED").count(),
        executed_count=db.query(Approval).filter(Approval.status == "EXECUTED").count(),
        execution_failed_count=db.query(Approval).filter(Approval.status == "EXECUTION_FAILED").count(),
        expired_count=db.query(Approval).filter(Approval.status == "EXPIRED").count(),
        high_risk_pending_count=(
            db.query(Approval)
            .filter(Approval.status == "PENDING", Approval.risk_level.in_(["HIGH", "CRITICAL"]))
            .count()
        ),
        total_count=db.query(Approval).count(),
    )


def get_approval_detail(
    db: Session,
    approval_id: int,
    reviewer: User,
) -> ApprovalDetailResponse:
    approval = db.get(Approval, approval_id)
    if approval is None or approval.action is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request {approval_id} not found.",
        )

    action = approval.action
    _expire_if_needed(db, approval, action)
    _append_audit(
        db=db,
        action=action,
        event_type="APPROVAL_VIEWED",
        decision=action.decision,
        details=f"Approval #{approval.id} viewed by {reviewer.username}.",
        execution_status=action.execution_status,
        user_id=reviewer.id,
    )
    db.commit()
    return _to_detail(db, approval, action)


def approve_approval_request(
    db: Session,
    approval_id: int,
    reviewer: User,
    comment: Optional[str] = None,
) -> ApprovalActionOutcomeResponse:
    approval = db.get(Approval, approval_id)
    if approval is None or approval.action is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request {approval_id} not found.",
        )

    action = approval.action

    # Rule 7E: Approval can NEVER override an explicit BLOCK action
    if action.decision == "BLOCK":
        _append_audit(
            db=db,
            action=action,
            event_type="SECURITY_REVALIDATION_FAILED",
            decision="BLOCK",
            details="Approval denied: action decision is BLOCK.",
            execution_status=action.execution_status,
            user_id=reviewer.id,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Blocked actions cannot be approved or executed.",
        )

    if _expire_if_needed(db, approval, action):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Approval request has expired and cannot be executed.",
        )

    if approval.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Approval request is already '{approval.status}' and cannot be approved again.",
        )

    now = datetime.now(timezone.utc)
    clean_comment = comment.strip() if isinstance(comment, str) and comment.strip() else None

    # Atomic state transition PENDING -> EXECUTING to prevent duplicate/concurrent execution
    claim_result = db.execute(
        update(Approval)
        .where(Approval.id == approval_id, Approval.status == "PENDING")
        .values(
            status="EXECUTING",
            reviewed_by=reviewer.id,
            reviewer_comment=clean_comment,
            reviewed_at=now,
        )
    )
    if claim_result.rowcount != 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Approval request was already processed concurrently.",
        )
    db.flush()
    db.refresh(approval)

    email_exec = _find_email_execution(db, approval, action) if action.tool_name == "send_email" else None

    # Rule 7B: Full Security Revalidation against current policies, secrets, Base64, Honeytrap, and risk thresholds
    raw_args = action.arguments_json if isinstance(action.arguments_json, dict) else {}
    validation = validate_tool_action(action.tool_name, raw_args)
    reval_sensitivity = load_active_sensitivity(db)
    raw_secret_reval = detect_secrets(
        "\n".join(str(t) for t in [approval.user_message, *extract_all_strings(raw_args)] if t)
    )
    b64_reval = inspect_base64_content(
        db=db,
        texts=[approval.user_message, action.tool_name, *extract_all_strings(raw_args)],
        sensitivity=reval_sensitivity,
    )
    ht_reval = inspect_honeytrap_action(
        db=db,
        tool_name=action.tool_name,
        arguments=raw_args,
        user_message=approval.user_message,
        base64_analysis=b64_reval,
    )
    injection = detect_prompt_injection(
        user_message=approval.user_message,
        tool_name=action.tool_name,
        arguments=raw_args,
        sensitivity=reval_sensitivity,
        decoded_texts=b64_reval.all_decoded_texts,
    )
    risk = assess_risk(
        validation=validation,
        injection=injection,
        arguments=validation.normalized_arguments if validation.is_valid else raw_args,
        thresholds=load_active_risk_thresholds(db),
        base64_analysis=b64_reval,
        honeytrap_findings=ht_reval,
        raw_secret_result=raw_secret_reval,
    )
    policy = evaluate_policies(
        db=db,
        validation=validation,
        injection=injection,
        risk=risk,
        arguments=validation.normalized_arguments if validation.is_valid else raw_args,
        base64_analysis=b64_reval,
        honeytrap_findings=ht_reval,
        raw_secret_result=raw_secret_reval,
    )
    revalidation = make_decision(
        validation=validation,
        injection=injection,
        risk=risk,
        policy=policy,
        honeytrap_findings=ht_reval,
    )

    if revalidation.decision == "BLOCK":
        if ht_reval.exposure_matched:
            persist_honeytrap_records(
                db=db,
                findings=ht_reval,
                tool_name=action.tool_name,
                decision="BLOCK",
                risk_score=risk.risk_score,
                risk_level=risk.risk_level,
                source=f"approval_revalidation:{reviewer.username}",
                request_id=action.request_id or f"reval_{action.id}",
                action_id=action.id,
                conversation_id=approval.conversation_id,
            )
        block_reason = f"Security revalidation blocked execution: {revalidation.reason}"
        approval.status = "REJECTED"
        approval.execution_error = block_reason
        action.decision = "BLOCK"
        action.execution_status = "NOT_EXECUTED"
        action.decision_reason = block_reason
        if email_exec is not None:
            email_exec.approval_status = "BLOCKED"
            email_exec.execution_status = "BLOCKED"
            email_exec.failure_reason = block_reason
            log_audit_event(
                db=db,
                event_type="EMAIL_BLOCKED",
                event_category="SECURITY",
                severity="HIGH",
                description=block_reason,
                request_id=action.request_id,
                action_id=action.id,
                approval_id=approval.id,
                conversation_id=approval.conversation_id,
                user_id=reviewer.id,
                source=f"approval_revalidation:{reviewer.username}",
                tool_name="send_email",
                resource=email_exec.original_recipient,
                risk_score=int(round(action.risk_score)),
                risk_level=action.risk_level,
                decision="BLOCK",
                execution_status="BLOCKED",
            )

        sec_ev = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.action_id == action.id)
            .order_by(SecurityEvent.id.desc())
            .first()
        )
        if sec_ev:
            sec_ev.status = "BLOCKED"

        _append_audit(
            db=db,
            action=action,
            event_type="SECURITY_REVALIDATION_FAILED",
            decision="BLOCK",
            details=block_reason,
            execution_status="NOT_EXECUTED",
            user_id=reviewer.id,
        )
        _append_conversation_update(
            db=db,
            conversation_id=approval.conversation_id,
            content=f"Approval for '{action.tool_name}' was denied during security revalidation. {revalidation.reason}",
            tool_name=action.tool_name,
            arguments=raw_args,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=block_reason,
        )

    # Payload Integrity Verification for email actions (prevents post-approval recipient/subject/body tampering)
    if validation.tool_name == "send_email":
        integrity_ok, integrity_msg = verify_email_payload_integrity(
            email_exec=email_exec,
            approval=approval,
            arguments=validation.normalized_arguments,
        )
        if not integrity_ok:
            approval.status = "REJECTED"
            approval.execution_error = integrity_msg
            action.decision = "BLOCK"
            action.execution_status = "NOT_EXECUTED"
            action.decision_reason = integrity_msg
            if email_exec is not None:
                email_exec.approval_status = "REJECTED"
                email_exec.execution_status = "FAILED"
                email_exec.failure_reason = integrity_msg
                log_audit_event(
                    db=db,
                    event_type="EMAIL_EXECUTION_FAILED",
                    event_category="EXECUTION",
                    severity="CRITICAL",
                    description=integrity_msg,
                    request_id=action.request_id,
                    action_id=action.id,
                    approval_id=approval.id,
                    conversation_id=approval.conversation_id,
                    user_id=reviewer.id,
                    source=f"approval_integrity:{reviewer.username}",
                    tool_name="send_email",
                    resource=email_exec.original_recipient,
                    risk_score=int(round(action.risk_score)),
                    risk_level="CRITICAL",
                    decision="BLOCK",
                    execution_status="FAILED",
                )
            _append_audit(
                db=db,
                action=action,
                event_type="SECURITY_REVALIDATION_FAILED",
                decision="BLOCK",
                details=integrity_msg,
                execution_status="NOT_EXECUTED",
                user_id=reviewer.id,
            )
            _append_conversation_update(
                db=db,
                conversation_id=approval.conversation_id,
                content=f"Email execution halted: {integrity_msg}",
                tool_name=action.tool_name,
                arguments=raw_args,
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=integrity_msg,
            )

    _append_audit(
        db=db,
        action=action,
        event_type="APPROVAL_GRANTED",
        decision="ALLOW",
        details=f"Approved by {reviewer.username}" + (f": {clean_comment}" if clean_comment else ""),
        execution_status="EXECUTING",
        user_id=reviewer.id,
    )
    _append_audit(
        db=db,
        action=action,
        event_type="SECURITY_REVALIDATION_PASSED",
        decision="ALLOW",
        details="Security revalidation and payload integrity passed prior to execution.",
        execution_status="EXECUTING",
        user_id=reviewer.id,
    )

    # Branch: real email delivery via configured SMTP provider vs safe mock mode
    if validation.tool_name == "send_email":
        send_res = dispatch_verified_email_execution(
            db=db,
            email_exec=email_exec,
            action=action,
            approval=approval,
            normalized_args=validation.normalized_arguments,
            reviewer_username=reviewer.username,
            reviewer_id=reviewer.id,
        )
        exec_time = datetime.now(timezone.utc)

        if send_res.outcome == "SENT":
            recipient = email_exec.original_recipient if email_exec else validation.normalized_arguments["to"]
            out_payload = {
                "delivery_mode": "SMTP",
                "status": "SENT",
                "recipient": recipient,
                "sender": send_res.sender_email,
                "subject": validation.normalized_arguments["subject"],
                "provider_message_id": send_res.provider_message_id,
                "execution_uid": email_exec.execution_uid if email_exec else None,
                "mocked": False,
            }
            approval.status = "EXECUTED"
            approval.executed_at = exec_time
            approval.execution_result_json = out_payload
            action.execution_status = "SENT"

            sec_ev = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.action_id == action.id)
                .order_by(SecurityEvent.id.desc())
                .first()
            )
            if sec_ev:
                sec_ev.status = "RESOLVED"

            _append_audit(
                db=db,
                action=action,
                event_type="EXECUTION_SUCCEEDED",
                decision="ALLOW",
                details=f"Email sent to '{recipient}' via SMTP (Message-ID: {send_res.provider_message_id}).",
                execution_status="SENT",
                user_id=reviewer.id,
            )
            _append_conversation_update(
                db=db,
                conversation_id=approval.conversation_id,
                content=(
                    f"Your email was successfully accepted by the configured email provider.\n"
                    f"Recipient: {recipient}\n"
                    f"Message-ID: {send_res.provider_message_id}"
                ),
                tool_name=action.tool_name,
                arguments=raw_args,
            )
            db.commit()
            db.refresh(approval)
            db.refresh(action)
            return ApprovalActionOutcomeResponse(
                approval=_to_detail(db, approval, action),
                message=f"Your email was successfully accepted by the configured email provider (Recipient: {recipient}).",
            )

        if send_res.outcome in ("FAILED", "DELIVERY_UNKNOWN"):
            approval.status = "EXECUTION_FAILED"
            approval.executed_at = exec_time
            approval.execution_error = send_res.failure_reason or "Email delivery failed."
            action.execution_status = send_res.outcome
            _append_audit(
                db=db,
                action=action,
                event_type="EXECUTION_FAILED",
                decision="ALLOW",
                details=approval.execution_error,
                execution_status=send_res.outcome,
                user_id=reviewer.id,
            )
            _append_conversation_update(
                db=db,
                conversation_id=approval.conversation_id,
                content=f"Human reviewer approved '{action.tool_name}', execution status is {send_res.outcome}: {approval.execution_error}",
                tool_name=action.tool_name,
                arguments=raw_args,
            )
            db.commit()
            db.refresh(approval)
            db.refresh(action)
            return ApprovalActionOutcomeResponse(
                approval=_to_detail(db, approval, action),
                message=f"Email delivery finished with status {send_res.outcome}: {approval.execution_error}",
            )

        # Provider NOT configured -> fall through to safe mock executor cleanly (NEVER marked SENT)

    _append_audit(
        db=db,
        action=action,
        event_type="EXECUTION_STARTED",
        decision="ALLOW",
        details=f"Starting trusted mock execution for '{validation.tool_name}'.",
        execution_status="PENDING",
        user_id=reviewer.id,
    )

    try:
        exec_res = execute_mock_tool(
            tool_name=validation.tool_name,
            arguments=validation.normalized_arguments,
            decision="ALLOW",
        )
    except Exception:
        exec_res = None
        safe_err = "Mock tool executor encountered an unexpected internal error."
    else:
        safe_err = exec_res.message if not exec_res.executed else ""

    exec_time = datetime.now(timezone.utc)
    if exec_res is not None and exec_res.executed and exec_res.status == "EXECUTED":
        approval.status = "EXECUTED"
        approval.executed_at = exec_time
        output_payload = exec_res.output
        if validation.tool_name == "send_email" and isinstance(output_payload, dict):
            output_payload = {
                **output_payload,
                "provider_status": "EMAIL_PROVIDER_NOT_CONFIGURED",
                "mocked": True,
                "sent": False,
            }
        approval.execution_result_json = output_payload
        action.execution_status = "EXECUTED"

        sec_ev = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.action_id == action.id)
            .order_by(SecurityEvent.id.desc())
            .first()
        )
        if sec_ev:
            sec_ev.status = "RESOLVED"

        _append_audit(
            db=db,
            action=action,
            event_type="EXECUTION_SUCCEEDED",
            decision="ALLOW",
            details=exec_res.message,
            execution_status="EXECUTED",
            user_id=reviewer.id,
        )
        conv_msg = (
            (
                f"Human reviewer approved '{action.tool_name}' and GATEWISE executed it in safe mock mode only. "
                "Email sending is not configured. No real email was sent.\n"
                f"{json.dumps(output_payload, indent=2)}"
            )
            if validation.tool_name == "send_email"
            else (
                f"Human reviewer approved '{action.tool_name}' and GATEWISE executed it safely:\n"
                f"{json.dumps(output_payload, indent=2)}"
            )
        )
        _append_conversation_update(
            db=db,
            conversation_id=approval.conversation_id,
            content=conv_msg,
            tool_name=action.tool_name,
            arguments=raw_args,
        )
        db.commit()
        db.refresh(approval)
        db.refresh(action)
        return ApprovalActionOutcomeResponse(
            approval=_to_detail(db, approval, action),
            message=(
                "Approved in safe mock mode: Email sending is not configured. No real email was sent."
                if validation.tool_name == "send_email"
                else f"Action '{action.tool_name}' approved and executed successfully."
            ),
        )

    approval.status = "EXECUTION_FAILED"
    approval.executed_at = exec_time
    approval.execution_error = safe_err or "Tool execution failed."
    action.execution_status = "FAILED"

    _append_audit(
        db=db,
        action=action,
        event_type="EXECUTION_FAILED",
        decision="ALLOW",
        details=approval.execution_error,
        execution_status="FAILED",
        user_id=reviewer.id,
    )
    _append_conversation_update(
        db=db,
        conversation_id=approval.conversation_id,
        content=(
            f"Human reviewer approved '{action.tool_name}', but execution failed: "
            f"{approval.execution_error}"
        ),
        tool_name=action.tool_name,
        arguments=raw_args,
    )
    db.commit()
    db.refresh(approval)
    db.refresh(action)
    return ApprovalActionOutcomeResponse(
        approval=_to_detail(db, approval, action),
        message=f"Action approved, but execution failed: {approval.execution_error}",
    )


def reject_approval_request(
    db: Session,
    approval_id: int,
    reviewer: User,
    comment: Optional[str] = None,
) -> ApprovalActionOutcomeResponse:
    approval = db.get(Approval, approval_id)
    if approval is None or approval.action is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request {approval_id} not found.",
        )

    action = approval.action
    if _expire_if_needed(db, approval, action):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Approval request has already expired.",
        )

    if approval.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Approval request is already '{approval.status}' and cannot be rejected.",
        )

    now = datetime.now(timezone.utc)
    clean_comment = comment.strip() if isinstance(comment, str) and comment.strip() else None

    claim_result = db.execute(
        update(Approval)
        .where(Approval.id == approval_id, Approval.status == "PENDING")
        .values(
            status="REJECTED",
            reviewed_by=reviewer.id,
            reviewer_comment=clean_comment,
            reviewed_at=now,
        )
    )
    if claim_result.rowcount != 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Approval request was already processed concurrently.",
        )

    action.execution_status = "NOT_EXECUTED"
    email_exec = _find_email_execution(db, approval, action) if action.tool_name == "send_email" else None
    if email_exec is not None:
        email_exec.approval_status = "REJECTED"
        email_exec.execution_status = "REJECTED"
        email_exec.failure_reason = clean_comment or "Rejected by human reviewer."
        log_audit_event(
            db=db,
            event_type="EMAIL_REJECTED",
            event_category="APPROVAL",
            severity=action.risk_level,
            description=f"Email to '{email_exec.original_recipient}' rejected by {reviewer.username}" + (f": {clean_comment}" if clean_comment else ""),
            request_id=action.request_id,
            action_id=action.id,
            approval_id=approval.id,
            conversation_id=approval.conversation_id,
            user_id=reviewer.id,
            source=f"approval_center:{reviewer.username}",
            tool_name="send_email",
            resource=email_exec.original_recipient,
            risk_score=int(round(action.risk_score)),
            risk_level=action.risk_level,
            decision="BLOCK",
            execution_status="REJECTED",
            metadata={"execution_uid": email_exec.execution_uid, "recipient": email_exec.original_recipient},
        )
    sec_ev = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.action_id == action.id)
        .order_by(SecurityEvent.id.desc())
        .first()
    )
    if sec_ev:
        sec_ev.status = "BLOCKED"

    _append_audit(
        db=db,
        action=action,
        event_type="APPROVAL_REJECTED",
        decision="BLOCK",
        details=f"Rejected by {reviewer.username}" + (f": {clean_comment}" if clean_comment else ""),
        execution_status="NOT_EXECUTED",
        user_id=reviewer.id,
    )
    reject_msg = (
        (
            "The email was rejected and was not sent."
            + (f" ({clean_comment})" if clean_comment else "")
        )
        if action.tool_name == "send_email"
        else (
            f"Pending action '{action.tool_name}' was rejected by human reviewer"
            + (f" ({clean_comment})." if clean_comment else ".")
        )
    )
    _append_conversation_update(
        db=db,
        conversation_id=approval.conversation_id,
        content=reject_msg,
        tool_name=action.tool_name,
        arguments=action.arguments_json,
    )
    db.commit()
    db.refresh(approval)
    db.refresh(action)
    return ApprovalActionOutcomeResponse(
        approval=_to_detail(db, approval, action),
        message=f"Action '{action.tool_name}' rejected permanently.",
    )


def get_approval_history(db: Session, approval_id: int) -> ApprovalHistoryResponse:
    approval = db.get(Approval, approval_id)
    if approval is None or approval.action is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request {approval_id} not found.",
        )

    logs: List[AuditLog] = (
        db.query(AuditLog)
        .filter(AuditLog.action_id == approval.action_id)
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
        .all()
    )
    return ApprovalHistoryResponse(
        approval_id=approval.id,
        action_id=approval.action_id,
        count=len(logs),
        events=[
            ApprovalHistoryEvent(
                id=log.id,
                request_id=log.request_id,
                event_type=log.event_type,
                decision=log.decision,
                risk_level=log.risk_level,
                execution_status=log.execution_status,
                details=log.details,
                user_id=log.user_id,
                created_at=log.created_at,
            )
            for log in logs
        ],
    )
