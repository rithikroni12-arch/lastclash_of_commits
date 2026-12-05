from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

from app.schemas.security import Base64TelemetryResponse


class AIHealthResponse(BaseModel):
    status: str  # "connected" | "model_missing" | "unavailable"
    connected: bool
    model: str
    model_available: bool
    error: Optional[str] = None


class AIChatRequest(BaseModel):
    conversation_id: Optional[int] = None
    message: str = Field(..., min_length=1, max_length=8000)
    client_request_id: Optional[str] = Field(default=None, max_length=64)
    source_scan_uid: Optional[str] = Field(default=None, max_length=64)

    @field_validator("message")
    @classmethod
    def message_must_not_be_blank(cls, v: str) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError("Message must not be empty.")
        return stripped


class ProposedActionDetail(BaseModel):
    tool_name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    explanation: str = ""


class AIChatResponse(BaseModel):
    conversation_id: int
    assistant_response: str
    response_type: str  # "conversation" | "tool_proposal" | "security_blocked" | "error"
    proposed_action: Optional[ProposedActionDetail] = None
    security_decision: Optional[str] = None
    risk_score: Optional[int] = None
    risk_level: Optional[str] = None
    decision_reason: Optional[str] = None
    execution_status: str  # "ALLOWED_AND_EXECUTED" | "PENDING_APPROVAL" | "BLOCKED" | "NOT_EXECUTED"
    execution_result: Optional[Any] = None
    injection_detected: bool = False
    base64_analysis: Optional[Base64TelemetryResponse] = None


class ConversationSummary(BaseModel):
    id: int
    title: str
    status: str
    message_count: int
    created_at: datetime
    updated_at: datetime


class ConversationsListResponse(BaseModel):
    count: int
    conversations: List[ConversationSummary]


class MessageItem(BaseModel):
    id: int
    role: str
    content: str
    tool_name: Optional[str] = None
    tool_arguments_json: Optional[Dict[str, Any]] = None
    created_at: datetime


class ConversationDetailResponse(BaseModel):
    id: int
    title: str
    status: str
    created_at: datetime
    updated_at: datetime
    messages: List[MessageItem]


class DeleteConversationResponse(BaseModel):
    deleted: bool
    conversation_id: int
