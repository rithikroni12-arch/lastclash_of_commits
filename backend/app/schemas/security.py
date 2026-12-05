from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class SecurityActionRequest(BaseModel):
    agent_id: Optional[int] = None
    conversation_id: Optional[int] = None
    tool_name: str = Field(..., min_length=1, max_length=120)
    arguments: Any = Field(default_factory=dict)
    source: str = Field(default="api", min_length=1, max_length=64)
    user_message: Optional[str] = Field(default=None, max_length=8000)
    external_content: Optional[str] = Field(default=None, max_length=131072)
    source_scan_uid: Optional[str] = Field(default=None, max_length=64)


class InjectionFindingsResponse(BaseModel):
    is_suspicious: bool
    detection_score: int
    matched_patterns: List[str]
    explanation: str
    severity: str


class RiskAssessmentResponse(BaseModel):
    risk_score: int
    risk_level: str
    risk_factors: List[str]
    explanation: str


class PolicyEvaluationResponse(BaseModel):
    policy_decision: str
    explicit_block: bool
    missing_policy: bool
    matched_policies: List[str]
    violations: List[str]
    reasons: List[str]


class ExecutionResultResponse(BaseModel):
    executed: bool
    status: str
    output: Any = None
    message: str


class Base64TelemetryResponse(BaseModel):
    base64_detected: bool = False
    encoding_type: str = "NONE"
    decoding_depth: int = 0
    decoded_content_preview: str = ""
    suspicious_patterns: List[str] = Field(default_factory=list)
    detected_threat_categories: List[str] = Field(default_factory=list)
    secret_detection: List[Dict[str, Any]] = Field(default_factory=list)
    honeytoken_detected: bool = False
    honeytoken_hits: List[Dict[str, Any]] = Field(default_factory=list)
    masked_segments: List[Dict[str, Any]] = Field(default_factory=list)
    binary_payload_detected: bool = False
    oversized_segment_detected: bool = False
    excessive_nesting_detected: bool = False
    malformed_segment_detected: bool = False
    scan_errors: List[str] = Field(default_factory=list)


class SecurityPipelineResponse(BaseModel):
    request_id: str
    action_id: int
    source: str
    agent_id: Optional[int] = None
    conversation_id: Optional[int] = None
    tool_name: str
    proposed_arguments: Dict[str, Any]
    validation_errors: List[str]
    injection_detection: InjectionFindingsResponse
    risk_assessment: RiskAssessmentResponse
    policy_evaluation: PolicyEvaluationResponse
    final_decision: str
    decision_reason: str
    precedence_rule: str
    execution: ExecutionResultResponse
    base64_analysis: Optional[Base64TelemetryResponse] = None
    secret_detection: List[Dict[str, Any]] = Field(default_factory=list)
    honeytoken_detected: bool = False
    decoded_content_preview: str = ""


class SecurityEventItem(BaseModel):
    id: int
    action_id: Optional[int] = None
    event_type: str
    severity: str
    title: str
    description: Optional[str] = None
    detected_content: Optional[Dict[str, Any]] = None
    detection_source: str
    status: str
    created_at: datetime


class SecurityEventsListResponse(BaseModel):
    count: int
    events: List[SecurityEventItem]


class SecurityStatsResponse(BaseModel):
    total_actions_evaluated: int
    allowed_actions: int
    blocked_actions: int
    pending_approvals: int
    high_risk_actions: int
    detected_injection_attempts: int


class SecurityHealthResponse(BaseModel):
    status: str
    database_connected: bool
    active_policies_count: int
    services: Dict[str, str]
