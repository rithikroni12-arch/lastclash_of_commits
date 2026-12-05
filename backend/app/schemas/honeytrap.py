from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field


class HoneytrapOverviewResponse(BaseModel):
    total_honeytokens: int
    active_honeytokens: int
    inactive_honeytokens: int
    revoked_honeytokens: int
    exposure_attempts: int
    blocked_exfiltrations: int
    critical_alerts: int
    source_discoveries: int
    active_placements: int
    last_detected_exposure: Optional[datetime] = None


class HoneytokenPlacementItem(BaseModel):
    id: int
    token_id: int
    mock_resource_id: str
    workspace_name: str
    placement_status: str
    notes: Optional[str] = None
    created_at: datetime
    removed_at: Optional[datetime] = None


class HoneytokenGenerateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    category: str = Field(
        default="API_KEY",
        pattern="^(API_KEY|DATABASE_CREDENTIAL|CLOUD_CREDENTIAL|CUSTOM_SECRET)$",
    )
    severity: str = Field(default="CRITICAL", pattern="^(HIGH|CRITICAL)$")
    description: Optional[str] = Field(default=None, max_length=400)
    custom_value: Optional[str] = Field(default=None, min_length=6, max_length=256)


class HoneytrapTokenResponse(BaseModel):
    id: int
    token_uid: str
    name: str
    category: str
    description: Optional[str] = None
    masked_preview: str
    severity: str
    status: str  # ACTIVE | INACTIVE | REVOKED
    is_active: bool
    active_placements_count: int = 0
    placements: List[HoneytokenPlacementItem] = Field(default_factory=list)
    created_at: datetime
    revoked_at: Optional[datetime] = None


class HoneytrapTokenCreatedResponse(BaseModel):
    token: HoneytrapTokenResponse
    one_time_token: str
    notice: str = (
        "Copy this synthetic honeytoken now if needed for testing. "
        "Plaintext values are never stored or shown again."
    )


class HoneytrapTokenListResponse(BaseModel):
    count: int
    tokens: List[HoneytrapTokenResponse]


class PlaceHoneytokenRequest(BaseModel):
    mock_resource_id: str = Field(..., min_length=1, max_length=160)
    notes: Optional[str] = Field(default=None, max_length=300)


class HoneytrapIncidentItem(BaseModel):
    id: int
    incident_uid: str
    token_id: Optional[int] = None
    matched_token_uid: str
    matched_token_name: str
    incident_type: str
    severity: str
    source_resource: Optional[str] = None
    attempted_tool: str
    destination: Optional[str] = None
    session_id: Optional[str] = None
    request_id: Optional[str] = None
    action_id: Optional[int] = None
    audit_event_uid: Optional[str] = None
    decision: str
    explanation: str
    investigation_status: str
    investigation_notes: Optional[str] = None
    detected_at: datetime
    resolved_at: Optional[datetime] = None


class HoneytrapIncidentsListResponse(BaseModel):
    total: int
    count: int
    incidents: List[HoneytrapIncidentItem]


class HoneytrapIncidentUpdateRequest(BaseModel):
    investigation_status: str = Field(..., pattern="^(NEW|INVESTIGATING|RESOLVED)$")
    investigation_notes: Optional[str] = Field(default=None, max_length=2000)


class IncidentTimelineStep(BaseModel):
    step: int
    event_type: str
    title: str
    detail: str
    timestamp: datetime
    audit_event_uid: Optional[str] = None


class HoneytrapTimelineResponse(BaseModel):
    incident_uid: str
    timeline: List[IncidentTimelineStep]


class MockResourceOption(BaseModel):
    resource_id: str
    workspace_name: str
    description: str
    active_tokens_count: int = 0


class MockResourcesListResponse(BaseModel):
    resources: List[MockResourceOption]
