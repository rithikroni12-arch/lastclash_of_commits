from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


class EmailProviderConfigResponse(BaseModel):
    configured: bool
    status: str  # CONFIGURED | EMAIL_PROVIDER_NOT_CONFIGURED
    provider_type: str  # SMTP | NONE
    mode: str  # REAL_SMTP | MOCK_SAFE_MODE
    smtp_host: Optional[str] = None
    smtp_port: int = 587
    from_email: Optional[str] = None
    use_tls: bool = True
    username_configured: bool = False
    password_configured: bool = False
    detail: str


class EmailSendRequestPayload(BaseModel):
    to: str = Field(..., min_length=3, max_length=254)
    subject: str = Field(..., min_length=1, max_length=200)
    body: str = Field(default="", max_length=4000)
    attachments: List[str] = Field(default_factory=list)
    user_message: Optional[str] = Field(default=None, max_length=2000)
    conversation_id: Optional[int] = None
    source_scan_uid: Optional[str] = Field(default=None, max_length=64)

    @field_validator("attachments", mode="before")
    @classmethod
    def coerce_null_attachments(cls, v: Any) -> Any:
        if v is None:
            return []
        return v

    @field_validator("to", "subject")
    @classmethod
    def must_not_be_blank(cls, v: str) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError("Field must not be empty.")
        return stripped


class EmailExecutionResponse(BaseModel):
    id: int
    execution_uid: str
    action_id: Optional[int] = None
    approval_id: Optional[int] = None
    conversation_id: Optional[int] = None
    request_id: Optional[str] = None
    provider_type: str
    sender_email: Optional[str] = None
    original_recipient: str
    subject: str
    body_text: Optional[str] = None
    attachments: List[str] = Field(default_factory=list)
    payload_fingerprint: str
    security_decision: str
    approval_status: str
    execution_status: str
    provider_message_id: Optional[str] = None
    failure_reason: Optional[str] = None
    created_at: datetime
    approved_at: Optional[datetime] = None
    executed_at: Optional[datetime] = None


class EmailSendRequestResponse(BaseModel):
    request_id: str
    action_id: int
    approval_id: Optional[int] = None
    security_decision: str
    decision_reason: str
    risk_score: int
    risk_level: str
    provider_configured: bool
    email_execution: EmailExecutionResponse


class EmailExecutionListResponse(BaseModel):
    total: int
    count: int
    executions: List[EmailExecutionResponse]
