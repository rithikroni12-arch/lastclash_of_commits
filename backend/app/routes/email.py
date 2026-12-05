from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.approval import Approval
from app.schemas.email import (
    EmailExecutionListResponse,
    EmailExecutionResponse,
    EmailProviderConfigResponse,
    EmailSendRequestPayload,
    EmailSendRequestResponse,
)
from app.security.pipeline import run_security_pipeline
from app.services.email_service import (
    get_email_config_status,
    get_email_execution_by_id_or_uid,
    list_email_executions,
    to_email_execution_response,
)

router = APIRouter(prefix="/email", tags=["Email Execution"])


@router.get("/config", response_model=EmailProviderConfigResponse)
def get_email_provider_configuration():
    """Return non-secret live status of the configured email delivery provider."""
    return get_email_config_status()


@router.post("/send-request", response_model=EmailSendRequestResponse)
def submit_email_send_request(
    payload: EmailSendRequestPayload,
    db: Session = Depends(get_db),
):
    """
    Evaluate an email send proposal strictly through the central GATEWISE security pipeline.
    Creates an approval request (if required), blocks malicious payloads, or delivers ONLY
    when explicitly permitted by ALLOW policy and SMTP is configured.
    """
    args = {
        "to": payload.to,
        "subject": payload.subject,
        "body": payload.body,
    }
    if payload.attachments is not None:
        args["attachments"] = payload.attachments

    pipeline_res = run_security_pipeline(
        db=db,
        tool_name="send_email",
        arguments=args,
        source="email_api",
        user_message=payload.user_message or f"Send email to {payload.to} regarding {payload.subject}",
        conversation_id=payload.conversation_id,
        execute_if_allowed=True,
        source_scan_uid=payload.source_scan_uid,
    )

    approval_row = (
        db.query(Approval)
        .filter(Approval.action_id == pipeline_res.action_id)
        .first()
    )
    email_exec = get_email_execution_by_id_or_uid(
        db, pipeline_res.email_execution_uid or ""
    )
    cfg = get_email_config_status()
    return EmailSendRequestResponse(
        request_id=pipeline_res.request_id,
        action_id=pipeline_res.action_id,
        approval_id=approval_row.id if approval_row else None,
        security_decision=pipeline_res.decision.decision,
        decision_reason=pipeline_res.decision.reason,
        risk_score=pipeline_res.risk.risk_score,
        risk_level=pipeline_res.risk.risk_level,
        provider_configured=cfg.configured,
        email_execution=to_email_execution_response(email_exec),
    )


@router.get("/executions", response_model=EmailExecutionListResponse)
def get_email_executions(
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    return list_email_executions(db=db, status_filter=status, limit=limit, offset=offset)


@router.get("/executions/{execution_id}", response_model=EmailExecutionResponse)
def get_email_execution_detail(
    execution_id: str,
    db: Session = Depends(get_db),
):
    row = get_email_execution_by_id_or_uid(db, execution_id)
    return to_email_execution_response(row)
