from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field


class HoneytokenCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    raw_value: str = Field(..., min_length=6, max_length=256)
    category: str = Field(default="CANARY_SECRET", max_length=64)
    severity: str = Field(default="CRITICAL", pattern="^(HIGH|CRITICAL)$")
    description: Optional[str] = Field(default=None, max_length=400)


class HoneytokenStatusRequest(BaseModel):
    is_active: bool


class HoneytokenItemResponse(BaseModel):
    id: int
    token_uid: str
    name: str
    category: str
    description: Optional[str] = None
    masked_preview: str
    severity: str
    is_active: bool
    created_at: datetime


class HoneytokenListResponse(BaseModel):
    count: int
    honeytokens: List[HoneytokenItemResponse]


class GeneralSettingsPayload(BaseModel):
    app_name: str = Field(default="GATEWISE", min_length=1, max_length=80)
    environment: str = Field(default="development", max_length=32)
    language: str = Field(default="English", pattern="^(English|Spanish|German)$")
    theme: str = Field(default="Light", pattern="^(Light|Dark)$")
    default_risk_threshold: int = Field(default=80, ge=10, le=95)
    default_decision_behavior: str = Field(default="BLOCK", pattern="^(BLOCK|APPROVAL_REQUIRED)$")


class NotificationSettingsPayload(BaseModel):
    critical_threats: bool = True
    blocked_actions: bool = True
    approval_requests: bool = True
    suspicious_activity: bool = True
    system_errors: bool = True


class SecuritySettingsPayload(BaseModel):
    default_security_behavior: str = Field(default="BLOCK", pattern="^(BLOCK|APPROVAL_REQUIRED)$")
    unknown_tool_handling: str = Field(default="BLOCK", pattern="^(BLOCK|REQUIRE_APPROVAL)$")
    prompt_injection_sensitivity: str = Field(
        default="STANDARD", pattern="^(STRICT|STANDARD|RELAXED)$"
    )
    high_risk_action_handling: str = Field(
        default="REQUIRE_APPROVAL", pattern="^(BLOCK|REQUIRE_APPROVAL)$"
    )
    approval_requirements: str = Field(
        default="ALWAYS_SENSITIVE",
        pattern="^(ALWAYS_SENSITIVE|ALL_MUTATING|STRICT_ALL_TOOLS)$",
    )
    detect_prompt_injection: bool = True
    block_sensitive_files: bool = True
    require_approval_external_emails: bool = True
    enable_approval_workflow: bool = True
    approval_expiration_hours: int = Field(default=24, ge=1, le=168)


class BackupSettingsPayload(BaseModel):
    retention_days: int = Field(default=90, ge=7, le=3650)
    default_export_format: str = Field(default="json", pattern="^(json|csv)$")


class IntegrationItemStatus(BaseModel):
    name: str
    status: str  # CONNECTED | DEGRADED | OFFLINE | ACTIVE
    detail: str
    endpoint_hint: Optional[str] = None


class IntegrationsStatusResponse(BaseModel):
    overall_status: str
    integrations: List[IntegrationItemStatus]
    checked_at: datetime


class AllSettingsResponse(BaseModel):
    general: GeneralSettingsPayload
    notifications: NotificationSettingsPayload
    security: SecuritySettingsPayload
    backup: BackupSettingsPayload
    updated_at: Optional[datetime] = None


class ResetSettingsRequest(BaseModel):
    confirm: bool = Field(default=False)


class ResetSettingsResponse(BaseModel):
    message: str
    settings: AllSettingsResponse
