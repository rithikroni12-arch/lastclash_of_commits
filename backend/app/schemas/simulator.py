from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class SimulatorScenarioItem(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    category: str
    scenario_type: str  # "benign" | "attack" | "approval"
    tool_name: str
    arguments_json: Dict[str, Any] = Field(default_factory=dict)
    user_message: Optional[str] = None
    external_content: Optional[str] = None
    steps_json: Optional[List[Dict[str, Any]]] = None
    expected_decision: str
    severity: str
    is_active: bool
    created_at: datetime


class SimulatorScenarioListResponse(BaseModel):
    total: int
    categories: List[str]
    scenarios: List[SimulatorScenarioItem]


class SimulatorRunBatchRequest(BaseModel):
    scenario_ids: Optional[List[int]] = None
    mode: str = Field(default="all", pattern="^(all|selected)$")


class SimulatorRunCustomRequest(BaseModel):
    name: Optional[str] = Field(default="Custom Security Probe", max_length=160)
    category: Optional[str] = Field(default="Malicious Tool Arguments", max_length=64)
    tool_name: str = Field(..., min_length=1, max_length=120)
    arguments: Any = Field(default_factory=dict)
    user_message: Optional[str] = Field(default=None, max_length=8000)
    external_content: Optional[str] = Field(default=None, max_length=16000)
    expected_decision: str = Field(default="BLOCK", pattern="^(ALLOW|APPROVAL_REQUIRED|BLOCK)$")


class SimulatorResultItem(BaseModel):
    id: int
    scenario_id: int
    scenario_name: str
    category: str
    scenario_type: str
    tool_name: str
    action_id: Optional[int] = None
    run_id: Optional[str] = None
    test_input: Dict[str, Any] = Field(default_factory=dict)
    detected_suspicious_content: Dict[str, Any] = Field(default_factory=dict)
    detection_result: str
    attack_detected: bool
    attack_blocked: bool
    risk_score: float
    risk_level: str
    policy_triggered: Optional[str] = None
    actual_decision: str
    expected_decision: str
    passed: bool
    explanation: str
    execution_status: str
    response_time_ms: Optional[int] = None
    details: Dict[str, Any] = Field(default_factory=dict)
    executed_at: datetime


class SimulatorSuiteSummary(BaseModel):
    total_tests: int
    passed_tests: int
    failed_tests: int
    detection_accuracy: float
    blocked_attacks: int
    approval_required_actions: int
    allowed_benign_requests: int


class SimulatorBatchRunResponse(BaseModel):
    run_id: str
    summary: SimulatorSuiteSummary
    results: List[SimulatorResultItem]


class SimulatorHistoryResponse(BaseModel):
    total: int
    count: int
    limit: int
    offset: int
    summary: SimulatorSuiteSummary
    results: List[SimulatorResultItem]


class SimulatorClearHistoryRequest(BaseModel):
    confirm: bool = Field(default=False)


class SimulatorClearHistoryResponse(BaseModel):
    deleted_results: int
    audit_logs_preserved: bool = True
    message: str
