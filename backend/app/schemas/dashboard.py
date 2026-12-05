from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel


class MetricComparison(BaseModel):
    available: bool
    percent_change: Optional[float] = None
    previous_value: Optional[int] = None
    label: str


class HoneytrapIncidentBrief(BaseModel):
    incident_uid: str
    matched_token_name: str
    severity: str
    attempted_tool: str
    decision: str
    audit_event_uid: Optional[str] = None
    detected_at: datetime


class DashboardOverviewResponse(BaseModel):
    range: str
    overall_status: str
    total_actions: int
    allowed_actions: int
    blocked_actions: int
    pending_approvals: int
    prompt_injection_attempts: int
    critical_security_events: int
    successful_executions: int
    failed_executions: int
    honeytoken_exposure_attempts: int = 0
    blocked_honeytoken_incidents: int = 0
    critical_honeytrap_alerts: int = 0
    latest_honeytrap_incidents: List[HoneytrapIncidentBrief] = []
    total_actions_comparison: MetricComparison
    allowed_actions_comparison: MetricComparison
    blocked_actions_comparison: MetricComparison
    prompt_injection_comparison: MetricComparison
    critical_events_comparison: MetricComparison
    generated_at: datetime


class ActivityBucket(BaseModel):
    label: str
    timestamp: str
    allowed: int
    blocked: int
    approval_required: int


class DashboardActivityResponse(BaseModel):
    range: str
    grouping: str  # "hourly" | "daily"
    total_points: int
    buckets: List[ActivityBucket]


class ThreatEventSummary(BaseModel):
    id: int
    event_type: str
    severity: str
    description: str
    tool_name: Optional[str] = None
    decision: Optional[str] = None
    audit_event_uid: Optional[str] = None
    created_at: datetime


class DashboardThreatsResponse(BaseModel):
    range: str
    prompt_injection_attempts: int
    critical_risk_actions: int
    high_risk_actions: int
    unknown_tool_attempts: int
    blocked_actions: int
    recent_threats: List[ThreatEventSummary]


class ToolUsageItem(BaseModel):
    tool_name: str
    total_calls: int
    allowed_count: int
    blocked_count: int
    approval_required_count: int
    executed_count: int
    failed_count: int


class DashboardToolUsageResponse(BaseModel):
    range: str
    count: int
    tools: List[ToolUsageItem]


class RecentActivityItem(BaseModel):
    id: int
    event_uid: str
    event_type: str
    event_category: str
    severity: str
    decision: str
    tool_name: Optional[str] = None
    description: str
    execution_status: str
    created_at: datetime


class DashboardRecentActivityResponse(BaseModel):
    count: int
    events: List[RecentActivityItem]


class ComponentHealthStatus(BaseModel):
    name: str
    status: str  # OPERATIONAL | WARNING | DEGRADED | OFFLINE | UNKNOWN
    detail: str


class DashboardHealthResponse(BaseModel):
    overall_status: str  # OPERATIONAL | WARNING | DEGRADED | OFFLINE | UNKNOWN
    backend: ComponentHealthStatus
    database: ComponentHealthStatus
    ollama: ComponentHealthStatus
    policy_engine: ComponentHealthStatus
    prompt_injection_detector: ComponentHealthStatus
    checked_at: datetime


class ApprovalBriefItem(BaseModel):
    id: int
    tool_name: str
    resource: Optional[str] = None
    risk_level: str
    status: str
    requested_at: datetime
    reviewed_at: Optional[datetime] = None


class DashboardApprovalsResponse(BaseModel):
    pending_count: int
    approved_count: int
    rejected_count: int
    executed_count: int
    oldest_pending: Optional[ApprovalBriefItem] = None
    pending_items: List[ApprovalBriefItem]
    recently_approved: List[ApprovalBriefItem]
    recently_rejected: List[ApprovalBriefItem]


class DecisionDistributionItem(BaseModel):
    decision: str
    count: int
    percentage: float


class DashboardDecisionsResponse(BaseModel):
    range: str
    total_actions: int
    other_count: int
    distribution: List[DecisionDistributionItem]
