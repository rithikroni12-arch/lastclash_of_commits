from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class IncidentSummaryItem(BaseModel):
    id: int
    incident_reference: str
    title: str
    description: Optional[str] = None
    severity: str
    status: str
    analyst_notes: Optional[str] = None
    first_seen_at: datetime
    last_seen_at: datetime
    source_type: str
    source_reference: Optional[str] = None
    primary_session_id: Optional[str] = None
    primary_request_id: Optional[str] = None
    event_count: int
    final_decision: str
    created_at: datetime
    updated_at: datetime


class IncidentOverviewResponse(BaseModel):
    total_incidents: int
    critical_incidents: int
    high_risk_incidents: int
    medium_risk_incidents: int
    low_risk_incidents: int
    active_investigations: int
    blocked_attack_attempts: int
    resolved_incidents: int
    recent_incidents: List[IncidentSummaryItem] = Field(default_factory=list)


class IncidentListResponse(BaseModel):
    total: int
    count: int
    limit: int
    offset: int
    incidents: List[IncidentSummaryItem] = Field(default_factory=list)


class IncidentDetailResponse(IncidentSummaryItem):
    affected_sessions: List[str] = Field(default_factory=list)
    related_documents: List[Dict[str, Any]] = Field(default_factory=list)
    related_tool_calls: List[Dict[str, Any]] = Field(default_factory=list)
    related_honeytokens: List[Dict[str, Any]] = Field(default_factory=list)
    related_approvals: List[Dict[str, Any]] = Field(default_factory=list)
    related_email_executions: List[Dict[str, Any]] = Field(default_factory=list)
    base64_findings_summary: List[Dict[str, Any]] = Field(default_factory=list)
    incomplete_chain_notes: List[str] = Field(default_factory=list)


class IncidentTimelineEventItem(BaseModel):
    id: int
    sequence_number: int
    audit_event_id: int
    event_uid: str
    timestamp: datetime
    event_type: str
    event_category: str
    component: str
    severity: str
    description: Optional[str] = None
    risk_score: Optional[int] = None
    risk_level: str
    decision: str
    execution_status: str
    related_record_type: Optional[str] = None
    related_record_id: Optional[str] = None
    link_route: Optional[str] = None
    evidence_preview: Dict[str, Any] = Field(default_factory=dict)
    stage_type: str
    relationship_type: str
    relationship_confidence: str
    relationship_reason: Optional[str] = None


class IncidentTimelineResponse(BaseModel):
    incident_id: int
    incident_reference: str
    count: int
    events: List[IncidentTimelineEventItem] = Field(default_factory=list)


class AttackChainNode(BaseModel):
    node_id: str
    sequence: int
    node_type: str  # SOURCE | DETECTION | AI_ACTION | SENSITIVE_DATA | HONEYTOKEN | APPROVAL | EXECUTION | FINAL_DECISION
    label: str
    subtitle: Optional[str] = None
    detail: Optional[str] = None
    visual_state: str  # CONFIRMED | INFERRED | BLOCKED | APPROVED | REJECTED | PENDING | EXECUTED | UNAVAILABLE
    timestamp: Optional[datetime] = None
    risk_score: Optional[int] = None
    audit_event_uid: Optional[str] = None
    link_route: Optional[str] = None


class AttackChainEdge(BaseModel):
    from_node: str
    to_node: str
    relationship_type: str
    confidence: str  # CONFIRMED | INFERRED
    reason: Optional[str] = None


class AttackChainResponse(BaseModel):
    incident_id: int
    incident_reference: str
    title: str
    severity: str
    status: str
    final_decision: str
    is_complete: bool
    incomplete_reason: Optional[str] = None
    nodes: List[AttackChainNode] = Field(default_factory=list)
    edges: List[AttackChainEdge] = Field(default_factory=list)


class IncidentStatusUpdateRequest(BaseModel):
    status: str = Field(
        ...,
        pattern="^(OPEN|INVESTIGATING|CONTAINED|RESOLVED|FALSE_POSITIVE)$",
    )
    analyst_notes: Optional[str] = Field(default=None, max_length=2000)


class IncidentRebuildResponse(BaseModel):
    reconstructed_count: int
    updated_count: int
    total_incidents: int
    rebuilt_at: datetime
