from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.policy import (
    GlobalSecuritySettingsResponse,
    GlobalSecuritySettingsUpdateRequest,
    PolicyCreateRequest,
    PolicyHistoryResponse,
    PolicyItemResponse,
    PolicyListResponse,
    PolicyStatusUpdateRequest,
    PolicyUpdateRequest,
    RiskRulesResponse,
    RiskRulesUpdateRequest,
    ToolPermissionsResponse,
    ToolPermissionsUpdateRequest,
)
from app.services.policy_service import (
    create_policy,
    delete_policy,
    get_global_settings,
    get_policy_by_id,
    get_policy_history,
    get_risk_rules,
    get_tool_permissions,
    list_all_policies,
    toggle_policy_status,
    update_global_settings,
    update_policy,
    update_risk_rules,
    update_tool_permissions,
)

router = APIRouter(prefix="/policies", tags=["Security Policies"])


@router.get("", response_model=PolicyListResponse)
def get_policies(db: Session = Depends(get_db)):
    """Retrieve all configured security policies from SQLite."""
    return list_all_policies(db)


@router.get("/settings", response_model=GlobalSecuritySettingsResponse)
def get_security_settings(db: Session = Depends(get_db)):
    """Retrieve global General & Advanced settings plus real-time status summary."""
    return get_global_settings(db)


@router.put("/settings", response_model=GlobalSecuritySettingsResponse)
def put_security_settings(
    payload: GlobalSecuritySettingsUpdateRequest,
    db: Session = Depends(get_db),
):
    """Validate and persist global General & Advanced security settings."""
    return update_global_settings(db, payload)


@router.get("/tool-permissions", response_model=ToolPermissionsResponse)
def get_tools_permissions(db: Session = Depends(get_db)):
    """Retrieve permissions for all supported AI tools."""
    return get_tool_permissions(db)


@router.put("/tool-permissions", response_model=ToolPermissionsResponse)
def put_tools_permissions(
    payload: ToolPermissionsUpdateRequest,
    db: Session = Depends(get_db),
):
    """Validate and update AI tool permissions in SQLite."""
    return update_tool_permissions(db, payload)


@router.get("/risk-rules", response_model=RiskRulesResponse)
def get_risk_rules_config(db: Session = Depends(get_db)):
    """Retrieve configured risk score thresholds and decision behaviors."""
    return get_risk_rules(db)


@router.put("/risk-rules", response_model=RiskRulesResponse)
def put_risk_rules_config(
    payload: RiskRulesUpdateRequest,
    db: Session = Depends(get_db),
):
    """Validate and update risk thresholds and decision behaviors."""
    return update_risk_rules(db, payload)


@router.get("/history", response_model=PolicyHistoryResponse)
def get_policies_history(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    """Retrieve policy modification history from the centralized Audit Trail."""
    return get_policy_history(db, limit=limit)


@router.get("/{policy_id}", response_model=PolicyItemResponse)
def get_one_policy(policy_id: int, db: Session = Depends(get_db)):
    """Retrieve a single security policy by ID."""
    return get_policy_by_id(db, policy_id)


@router.post("", response_model=PolicyItemResponse)
def post_policy(payload: PolicyCreateRequest, db: Session = Depends(get_db)):
    """Create and persist a new security policy."""
    return create_policy(db, payload)


@router.put("/{policy_id}", response_model=PolicyItemResponse)
def put_policy(
    policy_id: int,
    payload: PolicyUpdateRequest,
    db: Session = Depends(get_db),
):
    """Update an existing security policy."""
    return update_policy(db, policy_id, payload)


@router.patch("/{policy_id}/status", response_model=PolicyItemResponse)
def patch_policy_status(
    policy_id: int,
    payload: PolicyStatusUpdateRequest,
    db: Session = Depends(get_db),
):
    """Enable or disable an existing security policy."""
    return toggle_policy_status(db, policy_id, payload.is_enabled)


@router.delete("/{policy_id}")
def remove_policy(
    policy_id: int,
    confirm: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    """Delete a custom security policy upon explicit confirmation."""
    return delete_policy(db, policy_id=policy_id, confirm=confirm)
