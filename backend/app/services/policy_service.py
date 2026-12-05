from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.models.audit import AuditLog
from app.models.policy import Policy
from app.schemas.policy import (
    GlobalSecuritySettingsResponse,
    GlobalSecuritySettingsUpdateRequest,
    PolicyCreateRequest,
    PolicyHistoryItem,
    PolicyHistoryResponse,
    PolicyItemResponse,
    PolicyListResponse,
    PolicyStatusSummary,
    PolicyUpdateRequest,
    RiskRulesResponse,
    RiskRulesUpdateRequest,
    ToolPermissionItem,
    ToolPermissionsResponse,
    ToolPermissionsUpdateRequest,
)
from app.security.policy_engine import (
    DEFAULT_POLICY_SEED,
    SUPPORTED_TOOL_METADATA,
    load_active_risk_thresholds,
    seed_default_policies,
)
from app.security.validator import ALLOWED_TOOLS
from app.services.audit_service import log_audit_event, sanitize_audit_metadata

UNSAFE_EXPR_TOKENS = ("__import__", "eval(", "exec(", "lambda ", "subprocess", "os.system")


def _assert_safe_config_json(cfg: Dict[str, Any]) -> None:
    serialized = json.dumps(cfg).lower()
    for tok in UNSAFE_EXPR_TOKENS:
        if tok in serialized:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Policy configuration contains disallowed expression '{tok}'.",
            )


def _to_policy_item(row: Policy) -> PolicyItemResponse:
    return PolicyItemResponse(
        id=row.id,
        name=row.name,
        category=row.category,
        description=row.description,
        configuration_json=row.configuration_json if isinstance(row.configuration_json, dict) else {},
        is_enabled=bool(row.is_enabled),
        created_by=row.created_by,
        updated_at=row.updated_at,
    )


def _get_or_seed_core_policy(db: Session, name: str) -> Policy:
    pol = db.query(Policy).filter(Policy.name == name).first()
    if pol is None:
        seed_default_policies(db)
        pol = db.query(Policy).filter(Policy.name == name).first()
    if pol is None:
        seed_entry = next((item for item in DEFAULT_POLICY_SEED if item["name"] == name), None)
        if seed_entry is None:
            raise HTTPException(status_code=404, detail=f"Policy '{name}' not found.")
        pol = Policy(**seed_entry)
        db.add(pol)
        db.commit()
        db.refresh(pol)
    return pol


def list_all_policies(db: Session) -> PolicyListResponse:
    rows = db.query(Policy).order_by(Policy.id.asc()).all()
    return PolicyListResponse(
        count=len(rows),
        policies=[_to_policy_item(r) for r in rows],
    )


def get_policy_by_id(db: Session, policy_id: int) -> PolicyItemResponse:
    row = db.get(Policy, policy_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Policy {policy_id} not found.",
        )
    return _to_policy_item(row)


def create_policy(db: Session, payload: PolicyCreateRequest, actor: str = "admin") -> PolicyItemResponse:
    existing = db.query(Policy).filter(Policy.name == payload.name).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Policy with name '{payload.name}' already exists.",
        )
    _assert_safe_config_json(payload.configuration_json)

    # Validate explicit blocked_tools if provided
    for tool in payload.configuration_json.get("blocked_tools", []):
        if not isinstance(tool, str) or not tool.strip():
            raise HTTPException(status_code=422, detail="Invalid tool name in blocked_tools.")

    pol = Policy(
        name=payload.name,
        category=payload.category,
        description=payload.description,
        configuration_json=payload.configuration_json,
        is_enabled=payload.is_enabled,
        updated_at=datetime.now(timezone.utc),
    )
    db.add(pol)
    db.flush()

    log_audit_event(
        db=db,
        event_type="POLICY_CREATED",
        event_category="SYSTEM",
        severity="INFO",
        description=f"Policy '{pol.name}' ({pol.category}) created.",
        source=actor,
        decision="NOT_APPLICABLE",
        execution_status="NOT_EXECUTED",
        metadata={"policy_id": pol.id, "policy_name": pol.name, "category": pol.category},
    )
    db.commit()
    db.refresh(pol)
    return _to_policy_item(pol)


PROTECTED_CORE_POLICIES = {
    "general_security_rules",
    "tool_permissions_default",
    "risk_thresholds_default",
    "advanced_security_defaults",
}


def delete_policy(
    db: Session,
    policy_id: int,
    confirm: bool = False,
    actor: str = "admin",
) -> Dict[str, Any]:
    if not confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit confirmation (confirm=true) is required to delete a security policy.",
        )
    pol = db.get(Policy, policy_id)
    if pol is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Policy {policy_id} not found.")
    if pol.name in PROTECTED_CORE_POLICIES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Core policy '{pol.name}' cannot be deleted; disable or edit its settings instead.",
        )

    pol_name = pol.name
    pol_cat = pol.category
    db.delete(pol)
    log_audit_event(
        db=db,
        event_type="POLICY_DELETED",
        event_category="SYSTEM",
        severity="MEDIUM",
        description=f"Custom security policy '{pol_name}' ({pol_cat}) deleted.",
        source=actor,
        decision="NOT_APPLICABLE",
        execution_status="NOT_EXECUTED",
        metadata={"deleted_policy_id": policy_id, "policy_name": pol_name, "category": pol_cat},
    )
    db.commit()
    return {"deleted": True, "policy_id": policy_id, "policy_name": pol_name}


def update_policy(
    db: Session,
    policy_id: int,
    payload: PolicyUpdateRequest,
    actor: str = "admin",
) -> PolicyItemResponse:
    pol = db.get(Policy, policy_id)
    if pol is None:
        raise HTTPException(status_code=404, detail=f"Policy {policy_id} not found.")

    prev_snapshot = {
        "description": pol.description,
        "is_enabled": pol.is_enabled,
        "configuration_json": pol.configuration_json,
    }

    if payload.configuration_json is not None:
        _assert_safe_config_json(payload.configuration_json)
        pol.configuration_json = payload.configuration_json
    if payload.description is not None:
        pol.description = payload.description
    if payload.is_enabled is not None:
        pol.is_enabled = payload.is_enabled
    pol.updated_at = datetime.now(timezone.utc)

    log_audit_event(
        db=db,
        event_type="POLICY_UPDATED",
        event_category="SYSTEM",
        severity="INFO",
        description=f"Policy '{pol.name}' updated.",
        source=actor,
        decision="NOT_APPLICABLE",
        execution_status="NOT_EXECUTED",
        metadata={
            "policy_id": pol.id,
            "policy_name": pol.name,
            "previous": prev_snapshot,
            "new": {
                "description": pol.description,
                "is_enabled": pol.is_enabled,
                "configuration_json": pol.configuration_json,
            },
        },
    )
    db.commit()
    db.refresh(pol)
    return _to_policy_item(pol)


def toggle_policy_status(
    db: Session,
    policy_id: int,
    is_enabled: bool,
    actor: str = "admin",
) -> PolicyItemResponse:
    pol = db.get(Policy, policy_id)
    if pol is None:
        raise HTTPException(status_code=404, detail=f"Policy {policy_id} not found.")

    prev_state = bool(pol.is_enabled)
    pol.is_enabled = is_enabled
    pol.updated_at = datetime.now(timezone.utc)

    ev_type = "POLICY_ENABLED" if is_enabled else "POLICY_DISABLED"
    log_audit_event(
        db=db,
        event_type=ev_type,
        event_category="SYSTEM",
        severity="MEDIUM" if not is_enabled else "INFO",
        description=f"Policy '{pol.name}' {'enabled' if is_enabled else 'disabled'}.",
        source=actor,
        decision="NOT_APPLICABLE",
        execution_status="NOT_EXECUTED",
        metadata={
            "policy_id": pol.id,
            "policy_name": pol.name,
            "previous_enabled": prev_state,
            "new_enabled": is_enabled,
        },
    )
    db.commit()
    db.refresh(pol)
    return _to_policy_item(pol)


def get_tool_permissions(db: Session) -> ToolPermissionsResponse:
    pol = _get_or_seed_core_policy(db, "tool_permissions_default")
    cfg = pol.configuration_json if isinstance(pol.configuration_json, dict) else {}

    allowed = set(cfg.get("allowed_tools", []))
    approval = set(cfg.get("approval_required_tools", []))
    blocked = set(cfg.get("blocked_tools", []))
    disabled = set(cfg.get("disabled_tools", []))

    items: List[ToolPermissionItem] = []
    for tool_name in sorted(ALLOWED_TOOLS):
        meta = SUPPORTED_TOOL_METADATA[tool_name]
        if tool_name in blocked:
            action = "BLOCK"
        elif tool_name in approval:
            action = "REQUIRE_APPROVAL"
        elif tool_name in allowed:
            action = "ALLOW"
        else:
            action = "BLOCK"

        items.append(
            ToolPermissionItem(
                tool_name=tool_name,
                description=meta["description"],
                action=action,
                risk_level=meta["base_risk"],
                enabled=tool_name not in disabled,
                updated_at=pol.updated_at,
            )
        )

    return ToolPermissionsResponse(
        tools=items,
        unknown_tools_policy="BLOCK",
        updated_at=pol.updated_at,
    )


def update_tool_permissions(
    db: Session,
    payload: ToolPermissionsUpdateRequest,
    actor: str = "admin",
) -> ToolPermissionsResponse:
    pol = _get_or_seed_core_policy(db, "tool_permissions_default")
    cfg = dict(pol.configuration_json if isinstance(pol.configuration_json, dict) else {})

    for entry in payload.tools:
        if entry.tool_name not in ALLOWED_TOOLS:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Unknown or unsupported tool '{entry.tool_name}' cannot be registered.",
            )

    prev_summary = {
        "allowed_tools": cfg.get("allowed_tools", []),
        "approval_required_tools": cfg.get("approval_required_tools", []),
        "blocked_tools": cfg.get("blocked_tools", []),
        "disabled_tools": cfg.get("disabled_tools", []),
    }

    allowed_list: List[str] = []
    approval_list: List[str] = []
    blocked_list: List[str] = []
    disabled_list: List[str] = []

    by_name = {entry.tool_name: entry for entry in payload.tools}
    for tool_name in sorted(ALLOWED_TOOLS):
        if tool_name in by_name:
            entry = by_name[tool_name]
            act = entry.action
            enabled = entry.enabled
        else:
            # Preserve existing state if omitted from partial update
            if tool_name in prev_summary["blocked_tools"]:
                act = "BLOCK"
            elif tool_name in prev_summary["approval_required_tools"]:
                act = "REQUIRE_APPROVAL"
            elif tool_name in prev_summary["allowed_tools"]:
                act = "ALLOW"
            else:
                act = "BLOCK"
            enabled = tool_name not in prev_summary["disabled_tools"]

        if act == "ALLOW":
            allowed_list.append(tool_name)
        elif act == "REQUIRE_APPROVAL":
            approval_list.append(tool_name)
        else:
            blocked_list.append(tool_name)

        if not enabled:
            disabled_list.append(tool_name)

    cfg["allowed_tools"] = allowed_list
    cfg["approval_required_tools"] = approval_list
    cfg["blocked_tools"] = blocked_list
    cfg["disabled_tools"] = disabled_list

    pol.configuration_json = cfg
    pol.updated_at = datetime.now(timezone.utc)

    log_audit_event(
        db=db,
        event_type="TOOL_PERMISSION_CHANGED",
        event_category="SYSTEM",
        severity="MEDIUM",
        description="Updated AI tool permissions configuration.",
        source=actor,
        decision="NOT_APPLICABLE",
        execution_status="NOT_EXECUTED",
        metadata={
            "policy_id": pol.id,
            "previous": prev_summary,
            "new": {
                "allowed_tools": allowed_list,
                "approval_required_tools": approval_list,
                "blocked_tools": blocked_list,
                "disabled_tools": disabled_list,
            },
        },
    )
    db.commit()
    db.refresh(pol)
    return get_tool_permissions(db)


def get_risk_rules(db: Session) -> RiskRulesResponse:
    pol = _get_or_seed_core_policy(db, "risk_thresholds_default")
    cfg = load_active_risk_thresholds(db)
    return RiskRulesResponse(
        low_max=int(cfg["low_max"]),
        medium_max=int(cfg["medium_max"]),
        high_max=int(cfg["high_max"]),
        critical_min=int(cfg["high_max"]) + 1,
        low_behavior=str(cfg["low_behavior"]),
        medium_behavior=str(cfg["medium_behavior"]),
        high_behavior=str(cfg["high_behavior"]),
        critical_behavior=str(cfg["critical_behavior"]),
        updated_at=pol.updated_at,
    )


def update_risk_rules(
    db: Session,
    payload: RiskRulesUpdateRequest,
    actor: str = "admin",
) -> RiskRulesResponse:
    pol = _get_or_seed_core_policy(db, "risk_thresholds_default")
    prev_cfg = dict(pol.configuration_json if isinstance(pol.configuration_json, dict) else {})

    new_cfg = {
        "low_max": payload.low_max,
        "medium_max": payload.medium_max,
        "high_max": payload.high_max,
        "allow_max_score": payload.low_max,
        "approval_min_score": payload.low_max + 1,
        "block_min_score": payload.high_max + 1,
        "low_behavior": payload.low_behavior,
        "medium_behavior": payload.medium_behavior,
        "high_behavior": payload.high_behavior,
        "critical_behavior": payload.critical_behavior,
    }
    pol.configuration_json = new_cfg
    pol.updated_at = datetime.now(timezone.utc)

    log_audit_event(
        db=db,
        event_type="RISK_THRESHOLD_CHANGED",
        event_category="SYSTEM",
        severity="MEDIUM",
        description=(
            f"Risk thresholds updated: LOW 0-{payload.low_max}, "
            f"MEDIUM {payload.low_max + 1}-{payload.medium_max}, "
            f"HIGH {payload.medium_max + 1}-{payload.high_max}, "
            f"CRITICAL {payload.high_max + 1}-100."
        ),
        source=actor,
        decision="NOT_APPLICABLE",
        execution_status="NOT_EXECUTED",
        metadata={"policy_id": pol.id, "previous": prev_cfg, "new": new_cfg},
    )
    db.commit()
    db.refresh(pol)
    return get_risk_rules(db)


def build_status_summary(db: Session) -> PolicyStatusSummary:
    all_policies = db.query(Policy).all()
    active = [p for p in all_policies if p.is_enabled]
    disabled = [p for p in all_policies if not p.is_enabled]

    active_cats = {p.category for p in active}
    core_ok = "Tool Permissions" in active_cats and "Risk Rules" in active_cats

    perms = get_tool_permissions(db)
    allowed_cnt = sum(1 for t in perms.tools if t.enabled and t.action == "ALLOW")
    approval_cnt = sum(1 for t in perms.tools if t.enabled and t.action == "REQUIRE_APPROVAL")
    blocked_cnt = sum(1 for t in perms.tools if (not t.enabled) or t.action == "BLOCK")

    gen_pol = _get_or_seed_core_policy(db, "general_security_rules")
    gen_cfg = gen_pol.configuration_json if isinstance(gen_pol.configuration_json, dict) else {}
    pi_enabled = bool(gen_pol.is_enabled and gen_cfg.get("detect_prompt_injection", True))

    risk_cfg = load_active_risk_thresholds(db)
    last_updated = max((p.updated_at for p in all_policies if p.updated_at), default=None)

    return PolicyStatusSummary(
        overall_status="ACTIVE" if core_ok else "FAIL_CLOSED_MISSING_CORE_POLICY",
        active_policies_count=len(active),
        disabled_policies_count=len(disabled),
        total_policies_count=len(all_policies),
        allowed_tools_count=allowed_cnt,
        approval_required_tools_count=approval_cnt,
        blocked_tools_count=blocked_cnt,
        prompt_injection_enabled=pi_enabled,
        risk_thresholds={
            "low_max": int(risk_cfg["low_max"]),
            "medium_max": int(risk_cfg["medium_max"]),
            "high_max": int(risk_cfg["high_max"]),
            "critical_min": int(risk_cfg["high_max"]) + 1,
        },
        last_updated=last_updated,
    )


def get_global_settings(db: Session) -> GlobalSecuritySettingsResponse:
    gen_pol = _get_or_seed_core_policy(db, "general_security_rules")
    adv_pol = _get_or_seed_core_policy(db, "advanced_security_defaults")

    gen_cfg = gen_pol.configuration_json if isinstance(gen_pol.configuration_json, dict) else {}
    adv_cfg = adv_pol.configuration_json if isinstance(adv_pol.configuration_json, dict) else {}

    return GlobalSecuritySettingsResponse(
        detect_prompt_injection=bool(gen_cfg.get("detect_prompt_injection", True)),
        enable_risk_evaluation=bool(gen_cfg.get("enable_risk_evaluation", True)),
        enable_approval_workflow=bool(gen_cfg.get("enable_approval_workflow", True)),
        block_sensitive_files=bool(gen_cfg.get("block_sensitive_files", True)),
        require_approval_external_emails=bool(gen_cfg.get("require_approval_external_emails", True)),
        auto_deny_after_24h=bool(gen_cfg.get("auto_deny_after_24h", True)),
        default_unknown_action="BLOCK",
        prompt_injection_sensitivity=str(adv_cfg.get("prompt_injection_sensitivity", "STANDARD")).upper(),
        block_malicious_tool_instructions=bool(adv_cfg.get("block_malicious_tool_instructions", True)),
        log_detection_findings=bool(adv_cfg.get("log_detection_findings", True)),
        approval_expiration_hours=int(adv_cfg.get("approval_expiration_hours", 24)),
        revalidate_before_execution=True,
        block_unknown_tools=True,
        fail_closed=True,
        append_only_audit=True,
        status_summary=build_status_summary(db),
    )


def update_global_settings(
    db: Session,
    payload: GlobalSecuritySettingsUpdateRequest,
    actor: str = "admin",
) -> GlobalSecuritySettingsResponse:
    gen_pol = _get_or_seed_core_policy(db, "general_security_rules")
    adv_pol = _get_or_seed_core_policy(db, "advanced_security_defaults")

    prev_gen = dict(gen_pol.configuration_json if isinstance(gen_pol.configuration_json, dict) else {})
    prev_adv = dict(adv_pol.configuration_json if isinstance(adv_pol.configuration_json, dict) else {})

    new_gen = {
        "detect_prompt_injection": payload.detect_prompt_injection,
        "enable_risk_evaluation": payload.enable_risk_evaluation,
        "enable_approval_workflow": payload.enable_approval_workflow,
        "block_sensitive_files": payload.block_sensitive_files,
        "require_approval_external_emails": payload.require_approval_external_emails,
        "auto_deny_after_24h": payload.auto_deny_after_24h,
        "default_unknown_action": "BLOCK",
    }
    new_adv = {
        "prompt_injection_sensitivity": payload.prompt_injection_sensitivity,
        "block_malicious_tool_instructions": payload.block_malicious_tool_instructions,
        "log_detection_findings": payload.log_detection_findings,
        "approval_expiration_hours": payload.approval_expiration_hours,
        "revalidate_before_execution": True,
        "block_unknown_tools": True,
        "fail_closed": True,
        "append_only_audit": True,
    }

    now = datetime.now(timezone.utc)
    gen_pol.configuration_json = new_gen
    gen_pol.updated_at = now
    adv_pol.configuration_json = new_adv
    adv_pol.updated_at = now

    log_audit_event(
        db=db,
        event_type="SYSTEM_CONFIGURATION_CHANGED",
        event_category="SYSTEM",
        severity="MEDIUM",
        description="Updated GATEWISE global General and Advanced security settings.",
        source=actor,
        decision="NOT_APPLICABLE",
        execution_status="NOT_EXECUTED",
        metadata={
            "previous": {"general": prev_gen, "advanced": prev_adv},
            "new": {"general": new_gen, "advanced": new_adv},
        },
    )
    db.commit()
    return get_global_settings(db)


def get_policy_history(db: Session, limit: int = 50) -> PolicyHistoryResponse:
    policy_event_types = (
        "POLICY_CREATED",
        "POLICY_UPDATED",
        "POLICY_DELETED",
        "POLICY_ENABLED",
        "POLICY_DISABLED",
        "TOOL_PERMISSION_CHANGED",
        "RISK_THRESHOLD_CHANGED",
        "SYSTEM_CONFIGURATION_CHANGED",
    )
    rows = (
        db.query(AuditLog)
        .filter(AuditLog.event_type.in_(policy_event_types))
        .order_by(desc(AuditLog.created_at), desc(AuditLog.id))
        .limit(limit)
        .all()
    )
    return PolicyHistoryResponse(
        count=len(rows),
        events=[
            PolicyHistoryItem(
                id=r.id,
                event_uid=r.event_uid or f"evt_{r.id}",
                event_type=r.event_type,
                severity=r.severity or "INFO",
                details=r.details,
                source=r.source,
                metadata=sanitize_audit_metadata(r.metadata_json or {}),
                created_at=r.created_at,
            )
            for r in rows
        ],
    )
