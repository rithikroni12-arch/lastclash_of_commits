from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple
import uuid

from fastapi import HTTPException, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.models.action import ToolAction
from app.models.approval import Approval
from app.models.email_execution import EmailExecution
from app.schemas.email import (
    EmailExecutionListResponse,
    EmailExecutionResponse,
    EmailProviderConfigResponse,
)
from app.services.audit_service import log_audit_event
from app.services.email_provider_service import (
    EmailProviderSendResult,
    get_email_provider_config,
    send_email_via_configured_provider,
)


def compute_email_payload_fingerprint(
    recipient: str,
    subject: str,
    body: str,
    attachments: Optional[List[str]] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> str:
    """Compute a deterministic cryptographic SHA-256 fingerprint binding recipient, subject, body, attachments, and metadata."""
    clean_attachments = [str(item).strip() for item in (attachments or []) if str(item).strip()]
    clean_meta = metadata if isinstance(metadata, dict) else {}
    canonical_payload = {
        "recipient": (recipient or "").strip().lower(),
        "subject": (subject or "").strip(),
        "body": body or "",
        "attachments": clean_attachments,
        "metadata": clean_meta,
    }
    encoded = json.dumps(canonical_payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def verify_email_payload_integrity(
    email_exec: Optional[EmailExecution],
    approval: Approval,
    arguments: Dict[str, Any],
) -> Tuple[bool, str]:
    """Verify the original recipient, subject, body, attachments, and metadata were not modified after approval."""
    if email_exec is None and not approval.payload_fingerprint:
        return True, "No bound email payload fingerprint on legacy record."

    live_to = str(arguments.get("to") or "").strip()
    live_subj = str(arguments.get("subject") or "").strip()
    live_body = str(arguments.get("body") or "") if arguments.get("body") is not None else ""
    live_att = [str(a).strip() for a in (arguments.get("attachments") or []) if str(a).strip()]

    if email_exec is not None:
        if live_to.lower() != (email_exec.original_recipient or "").strip().lower():
            return (
                False,
                "Payload integrity check failed: recipient address changed after submission; approval invalidated and new review required.",
            )
        if live_subj != (email_exec.subject or "").strip():
            return (
                False,
                "Payload integrity check failed: email subject changed after submission; approval invalidated and new review required.",
            )
        if live_body != (email_exec.body_text or ""):
            return (
                False,
                "Payload integrity check failed: email body changed after submission; approval invalidated and new review required.",
            )
        expected_att = [str(a).strip() for a in (email_exec.attachments_json or []) if str(a).strip()]
        if live_att != expected_att:
            return (
                False,
                "Payload integrity check failed: email attachments changed after submission; approval invalidated and new review required.",
            )

        recomputed_fp = compute_email_payload_fingerprint(
            recipient=live_to,
            subject=live_subj,
            body=live_body,
            attachments=live_att,
            metadata=email_exec.metadata_json or {},
        )
        if recomputed_fp != email_exec.payload_fingerprint:
            return (
                False,
                "Payload integrity check failed: stored email payload fingerprint mismatch.",
            )
        if approval.payload_fingerprint and approval.payload_fingerprint != recomputed_fp:
            return (
                False,
                "Payload integrity check failed: approval payload hash does not match email record.",
            )
    elif approval.payload_fingerprint:
        recomputed_fp = compute_email_payload_fingerprint(
            recipient=live_to,
            subject=live_subj,
            body=live_body,
            attachments=live_att,
            metadata={"tool_name": "send_email"},
        )
        if recomputed_fp != approval.payload_fingerprint:
            return (
                False,
                "Payload integrity check failed: approval payload hash mismatch.",
            )

    return True, "Payload integrity verified."


def to_email_execution_response(row: EmailExecution) -> EmailExecutionResponse:
    return EmailExecutionResponse(
        id=row.id,
        execution_uid=row.execution_uid,
        action_id=row.action_id,
        approval_id=row.approval_id,
        conversation_id=row.conversation_id,
        request_id=row.request_id,
        provider_type=row.provider_type,
        sender_email=row.sender_email,
        original_recipient=row.original_recipient,
        subject=row.subject,
        body_text=row.body_text,
        attachments=row.attachments_json if isinstance(row.attachments_json, list) else [],
        payload_fingerprint=row.payload_fingerprint,
        security_decision=row.security_decision,
        approval_status=row.approval_status,
        execution_status=row.execution_status,
        provider_message_id=row.provider_message_id,
        failure_reason=row.failure_reason,
        created_at=row.created_at,
        approved_at=row.approved_at,
        executed_at=row.executed_at,
    )


def get_email_config_status() -> EmailProviderConfigResponse:
    cfg = get_email_provider_config()
    return EmailProviderConfigResponse(
        configured=cfg.configured,
        status=cfg.status,
        provider_type=cfg.provider_type,
        mode=cfg.mode,
        smtp_host=cfg.smtp_host or None,
        smtp_port=cfg.smtp_port,
        from_email=cfg.from_email or None,
        use_tls=cfg.use_tls,
        username_configured=bool(cfg.smtp_username),
        password_configured=bool(cfg.smtp_password),
        detail=cfg.detail,
    )


def create_email_execution_from_pipeline(
    db: Session,
    action: ToolAction,
    approval: Optional[Approval],
    raw_arguments: Dict[str, Any],
    decision: str,
    decision_reason: str,
    risk_score: int,
    risk_level: str,
    actor: str,
    source: str,
    request_id: str,
    conversation_id: Optional[int],
    provider_result: Optional[EmailProviderSendResult] = None,
) -> EmailExecution:
    """Persist EmailExecution binding recipient/subject/body/attachments and record EMAIL_* audit events."""
    cfg = get_email_provider_config()
    recipient = str(raw_arguments.get("to") or "").strip()
    subject = str(raw_arguments.get("subject") or "").strip()
    body = str(raw_arguments.get("body") or "") if raw_arguments.get("body") is not None else ""
    attachments = [
        str(a).strip()
        for a in (raw_arguments.get("attachments") or [])
        if isinstance(a, str) and a.strip()
    ]
    bound_meta = {"tool_name": "send_email", "source": source}
    fingerprint = compute_email_payload_fingerprint(
        recipient=recipient,
        subject=subject,
        body=body,
        attachments=attachments,
        metadata=bound_meta,
    )

    if approval is not None:
        approval.payload_fingerprint = fingerprint

    now = datetime.now(timezone.utc)
    if decision == "APPROVAL_REQUIRED":
        app_status = "PENDING"
        exec_status = "PENDING_APPROVAL"
        fail_reason = None
        msg_id = None
        exec_at = None
    elif decision == "ALLOW":
        app_status = "NOT_REQUIRED"
        if provider_result is not None:
            if provider_result.outcome == "SENT":
                exec_status = "SENT"
                fail_reason = None
                msg_id = provider_result.provider_message_id
                exec_at = now
            elif provider_result.outcome == "DELIVERY_UNKNOWN":
                exec_status = "DELIVERY_UNKNOWN"
                fail_reason = provider_result.failure_reason
                msg_id = provider_result.provider_message_id
                exec_at = now
            elif provider_result.outcome == "EMAIL_PROVIDER_NOT_CONFIGURED":
                exec_status = "EMAIL_PROVIDER_NOT_CONFIGURED"
                fail_reason = provider_result.failure_reason
                msg_id = None
                exec_at = now
            else:
                exec_status = "FAILED"
                fail_reason = provider_result.failure_reason
                msg_id = None
                exec_at = now
        else:
            exec_status = "EMAIL_PROVIDER_NOT_CONFIGURED" if not cfg.configured else "PENDING_APPROVAL"
            fail_reason = cfg.detail if not cfg.configured else None
            msg_id = None
            exec_at = now if not cfg.configured else None
    else:
        app_status = "BLOCKED"
        exec_status = "BLOCKED"
        fail_reason = decision_reason
        msg_id = None
        exec_at = None

    row = EmailExecution(
        execution_uid=f"emx_{uuid.uuid4().hex[:10]}",
        action_id=action.id,
        approval_id=approval.id if approval else None,
        conversation_id=conversation_id,
        request_id=request_id,
        provider_type=cfg.provider_type,
        sender_email=cfg.from_email or None,
        original_recipient=recipient[:254],
        subject=subject[:255],
        body_text=body,
        attachments_json=attachments,
        metadata_json=bound_meta,
        payload_fingerprint=fingerprint,
        security_decision=decision,
        approval_status=app_status,
        execution_status=exec_status,
        provider_message_id=msg_id,
        failure_reason=fail_reason,
        approved_at=now if decision == "ALLOW" else None,
        executed_at=exec_at,
    )
    db.add(row)
    db.flush()

    base_meta = {
        "execution_uid": row.execution_uid,
        "recipient": recipient,
        "payload_fingerprint": fingerprint,
        "provider_type": cfg.provider_type,
    }
    log_audit_event(
        db=db,
        event_type="EMAIL_PROPOSED",
        event_category="AI_ASSISTANT",
        severity="INFO",
        description=f"Outgoing email proposed to '{recipient}' (subject length {len(subject)}).",
        request_id=request_id,
        action_id=action.id,
        approval_id=approval.id if approval else None,
        conversation_id=conversation_id,
        source=actor,
        tool_name="send_email",
        resource=recipient,
        risk_score=risk_score,
        risk_level=risk_level,
        decision=decision,
        execution_status=exec_status,
        metadata=base_meta,
    )
    log_audit_event(
        db=db,
        event_type="EMAIL_SECURITY_SCAN_COMPLETED",
        event_category="SECURITY",
        severity=risk_level,
        description=f"Email security scan completed ({decision}): {decision_reason}",
        request_id=request_id,
        action_id=action.id,
        approval_id=approval.id if approval else None,
        conversation_id=conversation_id,
        source=actor,
        tool_name="send_email",
        resource=recipient,
        risk_score=risk_score,
        risk_level=risk_level,
        decision=decision,
        execution_status=exec_status,
        metadata=base_meta,
    )

    if decision == "APPROVAL_REQUIRED":
        log_audit_event(
            db=db,
            event_type="EMAIL_APPROVAL_REQUIRED",
            event_category="APPROVAL",
            severity=risk_level,
            description=f"Email to '{recipient}' held for human approval.",
            request_id=request_id,
            action_id=action.id,
            approval_id=approval.id if approval else None,
            conversation_id=conversation_id,
            source=actor,
            tool_name="send_email",
            resource=recipient,
            risk_score=risk_score,
            risk_level=risk_level,
            decision=decision,
            execution_status="PENDING_APPROVAL",
            metadata=base_meta,
        )
    elif decision == "BLOCK":
        log_audit_event(
            db=db,
            event_type="EMAIL_BLOCKED",
            event_category="SECURITY",
            severity="CRITICAL" if risk_level == "CRITICAL" else "HIGH",
            description=f"Email to '{recipient}' blocked before execution: {decision_reason}",
            request_id=request_id,
            action_id=action.id,
            approval_id=approval.id if approval else None,
            conversation_id=conversation_id,
            source=actor,
            tool_name="send_email",
            resource=recipient,
            risk_score=risk_score,
            risk_level=risk_level,
            decision="BLOCK",
            execution_status="BLOCKED",
            metadata=base_meta,
        )
    elif decision == "ALLOW" and provider_result is not None:
        _record_provider_outcome_audit(
            db=db,
            email_exec=row,
            action=action,
            approval=approval,
            actor=actor,
            decision="ALLOW",
            provider_result=provider_result,
            user_id=None,
        )

    return row


def _record_provider_outcome_audit(
    db: Session,
    email_exec: EmailExecution,
    action: ToolAction,
    approval: Optional[Approval],
    actor: str,
    decision: str,
    provider_result: EmailProviderSendResult,
    user_id: Optional[int],
) -> None:
    meta = {
        "execution_uid": email_exec.execution_uid,
        "recipient": email_exec.original_recipient,
        "provider_type": provider_result.provider_type,
        "provider_message_id": provider_result.provider_message_id,
        "payload_fingerprint": email_exec.payload_fingerprint,
    }
    if provider_result.outcome == "SENT":
        log_audit_event(
            db=db,
            event_type="EMAIL_SENT",
            event_category="EXECUTION",
            severity="LOW",
            description=f"Email delivered via {provider_result.provider_type} to '{email_exec.original_recipient}' (Message-ID: {provider_result.provider_message_id}).",
            request_id=action.request_id,
            action_id=action.id,
            approval_id=approval.id if approval else None,
            conversation_id=email_exec.conversation_id,
            user_id=user_id,
            source=actor,
            tool_name="send_email",
            resource=email_exec.original_recipient,
            risk_score=int(round(action.risk_score)),
            risk_level=action.risk_level,
            decision=decision,
            execution_status="SENT",
            metadata=meta,
        )
    elif provider_result.outcome == "DELIVERY_UNKNOWN":
        log_audit_event(
            db=db,
            event_type="EMAIL_DELIVERY_UNKNOWN",
            event_category="EXECUTION",
            severity="HIGH",
            description=provider_result.failure_reason or "Email delivery status uncertain after provider timeout.",
            request_id=action.request_id,
            action_id=action.id,
            approval_id=approval.id if approval else None,
            conversation_id=email_exec.conversation_id,
            user_id=user_id,
            source=actor,
            tool_name="send_email",
            resource=email_exec.original_recipient,
            risk_score=int(round(action.risk_score)),
            risk_level=action.risk_level,
            decision=decision,
            execution_status="DELIVERY_UNKNOWN",
            metadata=meta,
        )
    elif provider_result.outcome == "FAILED":
        log_audit_event(
            db=db,
            event_type="EMAIL_EXECUTION_FAILED",
            event_category="EXECUTION",
            severity="HIGH",
            description=provider_result.failure_reason or "Email delivery failed at configured SMTP provider.",
            request_id=action.request_id,
            action_id=action.id,
            approval_id=approval.id if approval else None,
            conversation_id=email_exec.conversation_id,
            user_id=user_id,
            source=actor,
            tool_name="send_email",
            resource=email_exec.original_recipient,
            risk_score=int(round(action.risk_score)),
            risk_level=action.risk_level,
            decision=decision,
            execution_status="FAILED",
            metadata=meta,
        )


def dispatch_verified_email_execution(
    db: Session,
    email_exec: Optional[EmailExecution],
    action: ToolAction,
    approval: Approval,
    normalized_args: Dict[str, Any],
    reviewer_username: str,
    reviewer_id: Optional[int],
) -> EmailProviderSendResult:
    """
    Execute an already-approved & revalidated send_email action through the configured SMTP provider.
    Only sends to the verified original_recipient. Leaves EXECUTING timestamped in DB before SMTP I/O.
    """
    cfg = get_email_provider_config()
    now = datetime.now(timezone.utc)
    recipient = email_exec.original_recipient if email_exec else str(normalized_args.get("to") or "").strip()
    subject = email_exec.subject if email_exec else str(normalized_args.get("subject") or "").strip()
    body = (email_exec.body_text if email_exec is not None else str(normalized_args.get("body") or "")) or ""
    attachments = (
        email_exec.attachments_json
        if email_exec is not None and isinstance(email_exec.attachments_json, list)
        else (normalized_args.get("attachments") or [])
    )

    if email_exec is not None:
        email_exec.approved_at = now
        email_exec.approval_status = "APPROVED"

    log_audit_event(
        db=db,
        event_type="EMAIL_APPROVED",
        event_category="APPROVAL",
        severity=action.risk_level,
        description=f"Email to '{recipient}' approved by {reviewer_username}.",
        request_id=action.request_id,
        action_id=action.id,
        approval_id=approval.id,
        conversation_id=approval.conversation_id,
        user_id=reviewer_id,
        source=f"approval_center:{reviewer_username}",
        tool_name="send_email",
        resource=recipient,
        risk_score=int(round(action.risk_score)),
        risk_level=action.risk_level,
        decision="ALLOW",
        execution_status="APPROVED",
        metadata={
            "execution_uid": email_exec.execution_uid if email_exec else None,
            "recipient": recipient,
            "payload_fingerprint": email_exec.payload_fingerprint if email_exec else approval.payload_fingerprint,
        },
    )

    if not cfg.configured:
        if email_exec is not None:
            email_exec.provider_type = "NONE"
            email_exec.sender_email = None
            email_exec.execution_status = "EMAIL_PROVIDER_NOT_CONFIGURED"
            email_exec.failure_reason = cfg.detail
            email_exec.executed_at = now
        return EmailProviderSendResult(
            outcome="EMAIL_PROVIDER_NOT_CONFIGURED",
            provider_type="NONE",
            sender_email=None,
            failure_reason=cfg.detail,
        )

    # Mark EXECUTING and persist prior to network SMTP delivery
    if email_exec is not None:
        email_exec.provider_type = "SMTP"
        email_exec.sender_email = cfg.from_email
        email_exec.execution_status = "EXECUTING"
    action.execution_status = "EXECUTING"
    log_audit_event(
        db=db,
        event_type="EMAIL_EXECUTION_STARTED",
        event_category="EXECUTION",
        severity="INFO",
        description=f"Starting SMTP email delivery to original recipient '{recipient}'.",
        request_id=action.request_id,
        action_id=action.id,
        approval_id=approval.id,
        conversation_id=approval.conversation_id,
        user_id=reviewer_id,
        source=f"approval_center:{reviewer_username}",
        tool_name="send_email",
        resource=recipient,
        risk_score=int(round(action.risk_score)),
        risk_level=action.risk_level,
        decision="ALLOW",
        execution_status="EXECUTING",
        metadata={
            "execution_uid": email_exec.execution_uid if email_exec else None,
            "recipient": recipient,
            "provider_type": "SMTP",
        },
    )
    db.commit()

    send_res = send_email_via_configured_provider(
        recipient=recipient,
        subject=subject,
        body=body,
        attachments=attachments,
    )
    exec_done_time = datetime.now(timezone.utc)

    if email_exec is not None:
        email_exec.executed_at = exec_done_time
        email_exec.provider_message_id = send_res.provider_message_id
        email_exec.failure_reason = send_res.failure_reason
        email_exec.execution_status = send_res.outcome
        _record_provider_outcome_audit(
            db=db,
            email_exec=email_exec,
            action=action,
            approval=approval,
            actor=f"approval_center:{reviewer_username}",
            decision="ALLOW",
            provider_result=send_res,
            user_id=reviewer_id,
        )

    return send_res


def get_email_execution_by_id_or_uid(db: Session, execution_id_or_uid: str) -> EmailExecution:
    row: Optional[EmailExecution] = None
    if execution_id_or_uid.isdigit():
        row = db.get(EmailExecution, int(execution_id_or_uid))
    if row is None:
        row = (
            db.query(EmailExecution)
            .filter(EmailExecution.execution_uid == execution_id_or_uid)
            .first()
        )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Email execution '{execution_id_or_uid}' not found.",
        )
    return row


def list_email_executions(
    db: Session,
    status_filter: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> EmailExecutionListResponse:
    query = db.query(EmailExecution)
    if status_filter and status_filter.upper() != "ALL":
        query = query.filter(EmailExecution.execution_status == status_filter.strip().upper())
    total = query.count()
    rows = (
        query.order_by(desc(EmailExecution.created_at), desc(EmailExecution.id))
        .offset(offset)
        .limit(limit)
        .all()
    )
    items = [to_email_execution_response(r) for r in rows]
    return EmailExecutionListResponse(total=total, count=len(items), executions=items)
