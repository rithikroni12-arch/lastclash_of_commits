from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

ALLOWED_POLICY_CATEGORIES = {"General", "Tool Permissions", "Risk Rules", "Advanced"}
ALLOWED_TOOL_ACTIONS = {"ALLOW", "REQUIRE_APPROVAL", "BLOCK"}
ALLOWED_SENSITIVITIES = {"STANDARD", "STRICT"}
ALLOWED_RISK_BEHAVIORS = {"ALLOW_IF_PERMITTED", "FOLLOW_TOOL_PERMISSION", "REQUIRE_APPROVAL", "BLOCK"}


class PolicyItemResponse(BaseModel):
    id: int
    name: str
    category: str
    description: Optional[str] = None
    configuration_json: Dict[str, Any] = Field(default_factory=dict)
    is_enabled: bool
    created_by: Optional[int] = None
    updated_at: datetime


class PolicyListResponse(BaseModel):
    count: int
    policies: List[PolicyItemResponse]


class PolicyCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    category: str
    description: Optional[str] = Field(default=None, max_length=1000)
    configuration_json: Dict[str, Any] = Field(default_factory=dict)
    is_enabled: bool = True

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError("Policy name must not be empty.")
        return stripped

    @field_validator("category")
    @classmethod
    def validate_category(cls, v: str) -> str:
        if v not in ALLOWED_POLICY_CATEGORIES:
            raise ValueError(f"Category must be one of {sorted(ALLOWED_POLICY_CATEGORIES)}.")
        return v


class PolicyUpdateRequest(BaseModel):
    description: Optional[str] = Field(default=None, max_length=1000)
    configuration_json: Optional[Dict[str, Any]] = None
    is_enabled: Optional[bool] = None


class PolicyStatusUpdateRequest(BaseModel):
    is_enabled: bool


class ToolPermissionItem(BaseModel):
    tool_name: str
    description: str
    action: str  # ALLOW | REQUIRE_APPROVAL | BLOCK
    risk_level: str
    enabled: bool
    updated_at: Optional[datetime] = None


class ToolPermissionsResponse(BaseModel):
    tools: List[ToolPermissionItem]
    unknown_tools_policy: str = "BLOCK"
    updated_at: Optional[datetime] = None


class ToolPermissionUpdateEntry(BaseModel):
    tool_name: str
    action: str
    enabled: bool = True

    @field_validator("action")
    @classmethod
    def validate_action(cls, v: str) -> str:
        upper = v.strip().upper()
        if upper not in ALLOWED_TOOL_ACTIONS:
            raise ValueError(f"Tool action must be one of {sorted(ALLOWED_TOOL_ACTIONS)}.")
        return upper


class ToolPermissionsUpdateRequest(BaseModel):
    tools: List[ToolPermissionUpdateEntry]


class RiskRulesResponse(BaseModel):
    low_max: int
    medium_max: int
    high_max: int
    critical_min: int
    low_behavior: str
    medium_behavior: str
    high_behavior: str
    critical_behavior: str
    updated_at: Optional[datetime] = None


class RiskRulesUpdateRequest(BaseModel):
    low_max: int = Field(..., ge=0, le=97)
    medium_max: int = Field(..., ge=1, le=98)
    high_max: int = Field(..., ge=2, le=99)
    low_behavior: str = "ALLOW_IF_PERMITTED"
    medium_behavior: str = "FOLLOW_TOOL_PERMISSION"
    high_behavior: str = "REQUIRE_APPROVAL"
    critical_behavior: str = "BLOCK"

    @model_validator(mode="after")
    def validate_ranges(self) -> "RiskRulesUpdateRequest":
        if not (0 <= self.low_max < self.medium_max < self.high_max <= 99):
            raise ValueError(
                "Risk thresholds must satisfy 0 <= low_max < medium_max < high_max <= 99 with no overlaps or gaps."
            )
        for field_name in ("low_behavior", "medium_behavior", "high_behavior", "critical_behavior"):
            val = getattr(self, field_name).strip().upper()
            if val not in ALLOWED_RISK_BEHAVIORS:
                raise ValueError(f"Invalid {field_name}: '{val}'.")
            setattr(self, field_name, val)
        return self


class PolicyStatusSummary(BaseModel):
    overall_status: str
    active_policies_count: int
    disabled_policies_count: int
    total_policies_count: int
    allowed_tools_count: int
    approval_required_tools_count: int
    blocked_tools_count: int
    prompt_injection_enabled: bool
    risk_thresholds: Dict[str, int]
    last_updated: Optional[datetime] = None


class GlobalSecuritySettingsResponse(BaseModel):
    # General
    detect_prompt_injection: bool
    enable_risk_evaluation: bool
    enable_approval_workflow: bool
    block_sensitive_files: bool
    require_approval_external_emails: bool
    auto_deny_after_24h: bool
    default_unknown_action: str
    # Advanced
    prompt_injection_sensitivity: str
    block_malicious_tool_instructions: bool
    log_detection_findings: bool
    approval_expiration_hours: int
    revalidate_before_execution: bool
    block_unknown_tools: bool
    fail_closed: bool
    append_only_audit: bool
    # Status panel summary
    status_summary: PolicyStatusSummary


class GlobalSecuritySettingsUpdateRequest(BaseModel):
    detect_prompt_injection: bool = True
    enable_risk_evaluation: bool = True
    enable_approval_workflow: bool = True
    block_sensitive_files: bool = True
    require_approval_external_emails: bool = True
    auto_deny_after_24h: bool = True
    default_unknown_action: str = "BLOCK"
    prompt_injection_sensitivity: str = "STANDARD"
    block_malicious_tool_instructions: bool = True
    log_detection_findings: bool = True
    approval_expiration_hours: int = Field(default=24, ge=1, le=168)
    revalidate_before_execution: bool = True
    block_unknown_tools: bool = True
    fail_closed: bool = True
    append_only_audit: bool = True

    @model_validator(mode="after")
    def validate_mandatory_controls(self) -> "GlobalSecuritySettingsUpdateRequest":
        if self.default_unknown_action.strip().upper() != "BLOCK":
            raise ValueError("default_unknown_action must remain 'BLOCK' to keep unknown tools denied.")
        self.default_unknown_action = "BLOCK"

        sens = self.prompt_injection_sensitivity.strip().upper()
        if sens not in ALLOWED_SENSITIVITIES:
            raise ValueError("prompt_injection_sensitivity must be 'STANDARD' or 'STRICT'.")
        self.prompt_injection_sensitivity = sens

        if not self.fail_closed or not self.block_unknown_tools or not self.revalidate_before_execution:
            raise ValueError(
                "Mandatory protections (fail_closed, block_unknown_tools, revalidate_before_execution) cannot be disabled."
            )
        return self


class PolicyHistoryItem(BaseModel):
    id: int
    event_uid: str
    event_type: str
    severity: str
    details: Optional[str] = None
    source: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class PolicyHistoryResponse(BaseModel):
    count: int
    events: List[PolicyHistoryItem]
