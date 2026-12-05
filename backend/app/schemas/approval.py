from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.schemas.email import EmailExecutionResponse


class ApprovalReviewRequest(BaseModel):
    comment: Optional[str] = Field(default=None, max_length=1000)


class ApprovalSummaryItem(BaseModel):
    id: int
    action_id: int
    request_id: Optional[str] = None
    tool_name: str
    action_type: str
    action_description: str
    resource: Optional[str] = None
    requested_by: str
    source: Optional[str] = None
    risk_score: int
    risk_level: str
    status: str
    reason: Optional[str] = None
    requested_at: datetime
    reviewed_at: Optional[datetime] = None
    executed_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    email_recipient: Optional[str] = None
    email_delivery_status: Optional[str] = None


class ApprovalListResponse(BaseModel):
    total: int
    count: int
    items: List[ApprovalSummaryItem]


class ApprovalStatsResponse(BaseModel):
    pending_count: int
    approved_count: int
    rejected_count: int
    executed_count: int
    execution_failed_count: int
    expired_count: int
    high_risk_pending_count: int
    total_count: int


class ApprovalDetailResponse(BaseModel):
    id: int
    action_id: int
    conversation_id: Optional[int] = None
    request_id: Optional[str] = None
    tool_name: str
    action_type: str
    resource: Optional[str] = None
    arguments: Dict[str, Any] = Field(default_factory=dict)
    user_message: Optional[str] = None
    ai_explanation: Optional[str] = None
    requested_by: str
    source: Optional[str] = None
    risk_score: int
    risk_level: str
    status: str
    decision_reason: Optional[str] = None
    injection_findings: Dict[str, Any] = Field(default_factory=dict)
    policy_evaluation: Dict[str, Any] = Field(default_factory=dict)
    reviewed_by: Optional[int] = None
    reviewer_name: Optional[str] = None
    reviewer_comment: Optional[str] = None
    requested_at: datetime
    reviewed_at: Optional[datetime] = None
    executed_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    email_recipient: Optional[str] = None
    email_delivery_status: Optional[str] = None
    execution_status: str
    execution_result: Optional[Any] = None
    execution_error: Optional[str] = None
    payload_fingerprint: Optional[str] = None
    email_execution: Optional[EmailExecutionResponse] = None


class ApprovalActionOutcomeResponse(BaseModel):
    approval: ApprovalDetailResponse
    message: str


class ApprovalHistoryEvent(BaseModel):
    id: int
    request_id: Optional[str] = None
    event_type: str
    decision: str
    risk_level: str
    execution_status: str
    details: Optional[str] = None
    user_id: Optional[int] = None
    created_at: datetime


class ApprovalHistoryResponse(BaseModel):
    approval_id: int
    action_id: int
    count: int
    events: List[ApprovalHistoryEvent]
