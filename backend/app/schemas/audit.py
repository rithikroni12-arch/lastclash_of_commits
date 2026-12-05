from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AuditEventItem(BaseModel):
    id: int
    event_uid: str
    request_id: Optional[str] = None
    action_id: Optional[int] = None
    approval_id: Optional[int] = None
    conversation_id: Optional[int] = None
    user_id: Optional[int] = None
    event_type: str
    event_category: str
    severity: str
    source: Optional[str] = None
    tool_name: Optional[str] = None
    resource: Optional[str] = None
    risk_score: Optional[int] = None
    risk_level: str
    decision: str
    execution_status: str
    details: Optional[str] = None
    created_at: datetime
    resolved_approval_id: Optional[int] = None
    approval_status: Optional[str] = None
    action_decision: Optional[str] = None
    session_status: Optional[str] = None
    email_execution_uid: Optional[str] = None
    email_delivery_status: Optional[str] = None


class AuditEventDetailResponse(AuditEventItem):
    metadata: Dict[str, Any] = Field(default_factory=dict)


class AuditSessionItem(BaseModel):
    session_key: str
    request_id: Optional[str] = None
    action_id: Optional[int] = None
    approval_id: Optional[int] = None
    has_approval: bool = False
    is_approvable: bool = False
    tool_name: Optional[str] = None
    resource: Optional[str] = None
    source: Optional[str] = None
    severity: str = "INFO"
    risk_score: Optional[int] = None
    risk_level: str = "INFO"
    decision: str = "NOT_APPLICABLE"
    session_status: str = "INFO"
    approval_status: Optional[str] = None
    email_execution_uid: Optional[str] = None
    email_delivery_status: Optional[str] = None
    latest_event_uid: str
    summary: Optional[str] = None
    event_count: int
    started_at: datetime
    last_activity_at: datetime
    events: List[AuditEventItem] = Field(default_factory=list)


class AuditSessionsListResponse(BaseModel):
    total: int
    count: int
    limit: int
    offset: int
    sessions: List[AuditSessionItem]


class AuditEventsListResponse(BaseModel):
    total: int
    count: int
    limit: int
    offset: int
    events: List[AuditEventItem]


class AuditStatsResponse(BaseModel):
    total_events: int
    critical_events: int
    high_severity_events: int
    blocked_actions: int
    pending_approvals: int
    successful_executions: int


class AuditRelatedEventsResponse(BaseModel):
    anchor_event_id: str
    count: int
    events: List[AuditEventItem]
