import csv
from datetime import datetime, timezone
import io
import json
from typing import Any, Dict, Optional, Tuple

from fastapi import HTTPException, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.config import settings as app_config
from app.database import check_db_connection
from app.models.audit import AuditLog
from app.models.policy import Policy
from app.models.setting import Setting
from app.models.simulator import SimulatorResult, SimulatorScenario
from app.models.user import User
from app.schemas.setting import (
    AllSettingsResponse,
    BackupSettingsPayload,
    GeneralSettingsPayload,
    IntegrationItemStatus,
    IntegrationsStatusResponse,
    NotificationSettingsPayload,
    ResetSettingsResponse,
    SecuritySettingsPayload,
)
from app.security.honeytoken_service import seed_default_honeytokens
from app.security.policy_engine import seed_default_policies
from app.security.validator import redact_sensitive_data
from app.services.audit_service import log_audit_event, sanitize_audit_metadata
from app.services.ollama_service import check_ollama_health

DEFAULT_SETTINGS_CONFIG: Dict[str, Dict[str, Any]] = {
    "general": {
        "app_name": "GATEWISE",
        "environment": app_config.app_env,
        "language": "English",
        "theme": "Light",
        "default_risk_threshold": 80,
        "default_decision_behavior": "BLOCK",
    },
    "notifications": {
        "critical_threats": True,
        "blocked_actions": True,
        "approval_requests": True,
        "suspicious_activity": True,
        "system_errors": True,
    },
    "security": {
        "default_security_behavior": "BLOCK",
        "unknown_tool_handling": "BLOCK",
        "prompt_injection_sensitivity": "STANDARD",
        "high_risk_action_handling": "REQUIRE_APPROVAL",
        "approval_requirements": "ALWAYS_SENSITIVE",
        "detect_prompt_injection": True,
        "block_sensitive_files": True,
        "require_approval_external_emails": True,
        "enable_approval_workflow": True,
        "approval_expiration_hours": 24,
    },
    "backup": {
        "retention_days": 90,
        "default_export_format": "json",
    },
}


def _resolve_default_user_id(db: Session) -> Optional[int]:
    user = db.query(User).order_by(User.id.asc()).first()
    return user.id if user else None


def _get_or_create_setting_row(db: Session, category: str) -> Setting:
    user_id = _resolve_default_user_id(db)
    q = db.query(Setting).filter(Setting.category == category)
    row = q.filter(Setting.user_id == user_id).first() if user_id is not None else q.first()
    if row is None:
        row = q.first()
    if row is None:
        row = Setting(
            user_id=user_id,
            category=category,
            configuration_json=dict(DEFAULT_SETTINGS_CONFIG[category]),
            updated_at=datetime.now(timezone.utc),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
    return row


def seed_default_settings(db: Session) -> None:
    seed_default_policies(db)
    seed_default_honeytokens(db)
    for cat in ("general", "notifications", "security", "backup"):
        _get_or_create_setting_row(db, cat)


def _sync_settings_to_policies(
    db: Session,
    general_cfg: Dict[str, Any],
    security_cfg: Dict[str, Any],
) -> None:
    """Keep active Policy rows synchronized with General and Security settings."""
    seed_default_policies(db)
    now = datetime.now(timezone.utc)

    gen_pol = db.query(Policy).filter(Policy.name == "general_security_rules").first()
    if gen_pol is not None:
        cur_gen = dict(gen_pol.configuration_json if isinstance(gen_pol.configuration_json, dict) else {})
        cur_gen.update(
            {
                "detect_prompt_injection": bool(security_cfg.get("detect_prompt_injection", True)),
                "block_sensitive_files": bool(security_cfg.get("block_sensitive_files", True)),
                "require_approval_external_emails": bool(security_cfg.get("require_approval_external_emails", True)),
                "enable_approval_workflow": bool(security_cfg.get("enable_approval_workflow", True)),
                "default_security_behavior": str(security_cfg.get("default_security_behavior", "BLOCK")).upper(),
            }
        )
        gen_pol.configuration_json = cur_gen
        gen_pol.updated_at = now

    risk_pol = db.query(Policy).filter(Policy.name == "risk_thresholds_default").first()
    if risk_pol is not None:
        cur_risk = dict(risk_pol.configuration_json if isinstance(risk_pol.configuration_json, dict) else {})
        block_min = int(general_cfg.get("default_risk_threshold", cur_risk.get("block_min_score", 80)))
        cur_risk["block_min_score"] = block_min
        cur_risk["high_max"] = max(int(cur_risk.get("medium_max", 59)), block_min - 1)
        cur_risk["high_behavior"] = str(security_cfg.get("high_risk_action_handling", "REQUIRE_APPROVAL")).upper()
        risk_pol.configuration_json = cur_risk
        risk_pol.updated_at = now

    adv_pol = db.query(Policy).filter(Policy.name == "advanced_security_defaults").first()
    if adv_pol is not None:
        cur_adv = dict(adv_pol.configuration_json if isinstance(adv_pol.configuration_json, dict) else {})
        cur_adv.update(
            {
                "prompt_injection_sensitivity": str(security_cfg.get("prompt_injection_sensitivity", "STANDARD")).upper(),
                "unknown_tool_handling": str(security_cfg.get("unknown_tool_handling", "BLOCK")).upper(),
                "approval_requirements": str(security_cfg.get("approval_requirements", "ALWAYS_SENSITIVE")).upper(),
                "approval_expiration_hours": int(security_cfg.get("approval_expiration_hours", 24)),
                "default_decision_behavior": str(general_cfg.get("default_decision_behavior", "BLOCK")).upper(),
                "block_unknown_tools": str(security_cfg.get("unknown_tool_handling", "BLOCK")).upper() == "BLOCK",
            }
        )
        adv_pol.configuration_json = cur_adv
        adv_pol.updated_at = now


def get_all_settings(db: Session) -> AllSettingsResponse:
    seed_default_settings(db)
    gen_row = _get_or_create_setting_row(db, "general")
    notif_row = _get_or_create_setting_row(db, "notifications")
    sec_row = _get_or_create_setting_row(db, "security")
    backup_row = _get_or_create_setting_row(db, "backup")

    gen_data = {**DEFAULT_SETTINGS_CONFIG["general"], **(gen_row.configuration_json or {})}
    gen_data["environment"] = app_config.app_env
    # Sync current block_min_score from active Risk Rules policy if edited via Policies page
    risk_pol = db.query(Policy).filter(Policy.name == "risk_thresholds_default").first()
    if risk_pol and isinstance(risk_pol.configuration_json, dict):
        if isinstance(risk_pol.configuration_json.get("block_min_score"), int):
            gen_data["default_risk_threshold"] = risk_pol.configuration_json["block_min_score"]

    sec_data = {**DEFAULT_SETTINGS_CONFIG["security"], **(sec_row.configuration_json or {})}
    gen_pol = db.query(Policy).filter(Policy.name == "general_security_rules").first()
    if gen_pol and isinstance(gen_pol.configuration_json, dict):
        for k in ("detect_prompt_injection", "block_sensitive_files", "require_approval_external_emails", "enable_approval_workflow"):
            if k in gen_pol.configuration_json:
                sec_data[k] = bool(gen_pol.configuration_json[k])

    adv_pol = db.query(Policy).filter(Policy.name == "advanced_security_defaults").first()
    if adv_pol and isinstance(adv_pol.configuration_json, dict):
        if "prompt_injection_sensitivity" in adv_pol.configuration_json:
            sec_data["prompt_injection_sensitivity"] = str(adv_pol.configuration_json["prompt_injection_sensitivity"]).upper()
        if "approval_expiration_hours" in adv_pol.configuration_json:
            sec_data["approval_expiration_hours"] = int(adv_pol.configuration_json["approval_expiration_hours"])
        if "unknown_tool_handling" in adv_pol.configuration_json:
            sec_data["unknown_tool_handling"] = str(adv_pol.configuration_json["unknown_tool_handling"]).upper()
        if "approval_requirements" in adv_pol.configuration_json:
            sec_data["approval_requirements"] = str(adv_pol.configuration_json["approval_requirements"]).upper()

    if risk_pol and isinstance(risk_pol.configuration_json, dict) and risk_pol.configuration_json.get("high_behavior"):
        hb = str(risk_pol.configuration_json["high_behavior"]).upper()
        if hb in ("BLOCK", "REQUIRE_APPROVAL"):
            sec_data["high_risk_action_handling"] = hb

    notif_data = {**DEFAULT_SETTINGS_CONFIG["notifications"], **(notif_row.configuration_json or {})}
    backup_data = {**DEFAULT_SETTINGS_CONFIG["backup"], **(backup_row.configuration_json or {})}

    timestamps = [r.updated_at for r in (gen_row, notif_row, sec_row, backup_row) if r.updated_at]
    return AllSettingsResponse(
        general=GeneralSettingsPayload(**gen_data),
        notifications=NotificationSettingsPayload(**notif_data),
        security=SecuritySettingsPayload(**sec_data),
        backup=BackupSettingsPayload(**backup_data),
        updated_at=max(timestamps) if timestamps else None,
    )


def update_general_settings(
    db: Session,
    payload: GeneralSettingsPayload,
    actor: str = "admin",
) -> AllSettingsResponse:
    seed_default_settings(db)
    row = _get_or_create_setting_row(db, "general")
    sec_row = _get_or_create_setting_row(db, "security")

    data = payload.model_dump()
    data["environment"] = app_config.app_env
    row.configuration_json = data
    row.updated_at = datetime.now(timezone.utc)

    sec_cfg = dict(sec_row.configuration_json or DEFAULT_SETTINGS_CONFIG["security"])
    _sync_settings_to_policies(db, data, sec_cfg)

    log_audit_event(
        db=db,
        event_type="SETTINGS_UPDATED",
        event_category="SYSTEM",
        severity="MEDIUM",
        description="Updated GATEWISE General Settings and synchronized security thresholds.",
        source=actor,
        decision="NOT_APPLICABLE",
        execution_status="COMPLETED",
        metadata={"section": "general", "settings": sanitize_audit_metadata(data)},
    )
    db.commit()
    return get_all_settings(db)


def update_notification_settings(
    db: Session,
    payload: NotificationSettingsPayload,
    actor: str = "admin",
) -> AllSettingsResponse:
    seed_default_settings(db)
    row = _get_or_create_setting_row(db, "notifications")
    data = payload.model_dump()
    row.configuration_json = data
    row.updated_at = datetime.now(timezone.utc)

    log_audit_event(
        db=db,
        event_type="SETTINGS_UPDATED",
        event_category="SYSTEM",
        severity="INFO",
        description="Updated GATEWISE Notification preferences.",
        source=actor,
        decision="NOT_APPLICABLE",
        execution_status="COMPLETED",
        metadata={"section": "notifications", "settings": data},
    )
    db.commit()
    return get_all_settings(db)


def update_security_settings(
    db: Session,
    payload: SecuritySettingsPayload,
    actor: str = "admin",
) -> AllSettingsResponse:
    seed_default_settings(db)
    row = _get_or_create_setting_row(db, "security")
    gen_row = _get_or_create_setting_row(db, "general")

    data = payload.model_dump()
    row.configuration_json = data
    row.updated_at = datetime.now(timezone.utc)

    gen_cfg = dict(gen_row.configuration_json or DEFAULT_SETTINGS_CONFIG["general"])
    _sync_settings_to_policies(db, gen_cfg, data)

    log_audit_event(
        db=db,
        event_type="SETTINGS_UPDATED",
        event_category="SYSTEM",
        severity="MEDIUM",
        description="Updated GATEWISE Security Settings and live enforcement policies.",
        source=actor,
        decision="NOT_APPLICABLE",
        execution_status="COMPLETED",
        metadata={"section": "security", "settings": sanitize_audit_metadata(data)},
    )
    db.commit()
    return get_all_settings(db)


def update_backup_settings(
    db: Session,
    payload: BackupSettingsPayload,
    actor: str = "admin",
) -> AllSettingsResponse:
    seed_default_settings(db)
    row = _get_or_create_setting_row(db, "backup")
    data = payload.model_dump()
    row.configuration_json = data
    row.updated_at = datetime.now(timezone.utc)

    log_audit_event(
        db=db,
        event_type="SETTINGS_UPDATED",
        event_category="SYSTEM",
        severity="INFO",
        description="Updated GATEWISE Backup & Export preferences.",
        source=actor,
        decision="NOT_APPLICABLE",
        execution_status="COMPLETED",
        metadata={"section": "backup", "settings": data},
    )
    db.commit()
    return get_all_settings(db)


def reset_all_settings(
    db: Session,
    confirm: bool,
    actor: str = "admin",
) -> ResetSettingsResponse:
    if not confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit confirmation (confirm=true) is required to reset settings.",
        )

    seed_default_settings(db)
    now = datetime.now(timezone.utc)
    for cat, default_cfg in DEFAULT_SETTINGS_CONFIG.items():
        row = _get_or_create_setting_row(db, cat)
        cfg_copy = dict(default_cfg)
        if cat == "general":
            cfg_copy["environment"] = app_config.app_env
        row.configuration_json = cfg_copy
        row.updated_at = now

    _sync_settings_to_policies(db, DEFAULT_SETTINGS_CONFIG["general"], DEFAULT_SETTINGS_CONFIG["security"])

    log_audit_event(
        db=db,
        event_type="SETTINGS_RESET",
        event_category="SYSTEM",
        severity="MEDIUM",
        description="Reset GATEWISE settings and security defaults to baseline configuration.",
        source=actor,
        decision="NOT_APPLICABLE",
        execution_status="COMPLETED",
        metadata={"reset_categories": list(DEFAULT_SETTINGS_CONFIG.keys())},
    )
    db.commit()
    return ResetSettingsResponse(
        message="Settings restored to secure defaults.",
        settings=get_all_settings(db),
    )


async def get_integrations_status(db: Session) -> IntegrationsStatusResponse:
    now = datetime.now(timezone.utc)
    db_ok = check_db_connection()

    try:
        ol = await check_ollama_health()
        if ol.connected and ol.model_available:
            ol_status = "CONNECTED"
            ol_detail = f"Model {ol.model} ready"
        elif ol.connected:
            ol_status = "DEGRADED"
            ol_detail = ol.error or f"Ollama running but model {ol.model} missing"
        else:
            ol_status = "OFFLINE"
            ol_detail = ol.error or "Local Ollama service unreachable"
    except Exception:
        ol_status = "OFFLINE"
        ol_detail = "Failed to probe Ollama integration"

    assistant_status = (
        "CONNECTED" if (db_ok and ol_status == "CONNECTED") else ("DEGRADED" if db_ok else "OFFLINE")
    )
    assistant_detail = (
        "Ollama AI Assistant guarded by GATEWISE security pipeline"
        if assistant_status == "CONNECTED"
        else "AI Assistant degraded while Ollama or Database is unavailable"
    )

    items = [
        IntegrationItemStatus(
            name="Ollama Local LLM",
            status=ol_status,
            detail=ol_detail,
            endpoint_hint=app_config.ollama_base_url,
        ),
        IntegrationItemStatus(
            name="Backend API",
            status="CONNECTED",
            detail=f"FastAPI service active ({app_config.app_env})",
            endpoint_hint=f"http://{app_config.api_host}:{app_config.api_port}/api",
        ),
        IntegrationItemStatus(
            name="Database",
            status="CONNECTED" if db_ok else "OFFLINE",
            detail="SQLite connected and operational" if db_ok else "Database connectivity check failed",
            endpoint_hint="sqlite://gatewise.db",
        ),
        IntegrationItemStatus(
            name="AI Assistant",
            status=assistant_status,
            detail=assistant_detail,
            endpoint_hint="/api/ai/chat",
        ),
    ]
    from app.services.email_provider_service import get_email_provider_config

    email_cfg = get_email_provider_config()
    items.append(
        IntegrationItemStatus(
            name="Email Provider (SMTP)",
            status="CONNECTED" if email_cfg.configured else "EMAIL_PROVIDER_NOT_CONFIGURED",
            detail=email_cfg.detail,
            endpoint_hint=(
                f"smtp://{email_cfg.smtp_host}:{email_cfg.smtp_port}"
                if email_cfg.smtp_host
                else "/api/email/config"
            ),
        )
    )

    overall = "CONNECTED" if all(i.status == "CONNECTED" for i in items) else "DEGRADED"
    return IntegrationsStatusResponse(
        overall_status=overall,
        integrations=items,
        checked_at=now,
    )


def export_safe_data(
    db: Session,
    target: str,
    fmt: str = "json",
    actor: str = "admin",
) -> Tuple[str, str, str]:
    """Export sanitized application data as JSON or CSV without exposing secrets or overwriting files."""
    clean_target = target.strip().lower()
    clean_fmt = fmt.strip().lower()
    if clean_fmt not in ("json", "csv"):
        raise HTTPException(status_code=422, detail="Export format must be 'json' or 'csv'.")

    allowed_targets = ("audit_logs", "simulator_results", "policies", "settings", "bundle")
    if clean_target not in allowed_targets:
        raise HTTPException(status_code=422, detail=f"Unsupported export target '{target}'.")

    if clean_target == "bundle" and clean_fmt == "csv":
        raise HTTPException(status_code=422, detail="Full bundle export supports JSON format only.")

    records: Any = None
    if clean_target == "audit_logs":
        rows = db.query(AuditLog).order_by(desc(AuditLog.created_at), desc(AuditLog.id)).limit(1000).all()
        records = [
            {
                "id": r.id,
                "event_uid": r.event_uid,
                "event_type": r.event_type,
                "event_category": r.event_category,
                "severity": r.severity,
                "source": r.source,
                "tool_name": r.tool_name,
                "resource": r.resource,
                "decision": r.decision,
                "execution_status": r.execution_status,
                "details": r.details,
                "metadata": sanitize_audit_metadata(r.metadata_json or {}),
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    elif clean_target == "simulator_results":
        rows = (
            db.query(SimulatorResult)
            .join(SimulatorScenario)
            .order_by(desc(SimulatorResult.executed_at), desc(SimulatorResult.id))
            .limit(1000)
            .all()
        )
        records = [
            {
                "id": r.id,
                "scenario_name": r.scenario.name if r.scenario else f"#{r.scenario_id}",
                "category": r.scenario.category if r.scenario else "Unknown",
                "actual_decision": r.actual_decision,
                "expected_decision": r.expected_decision,
                "passed": r.passed,
                "attack_detected": r.attack_detected,
                "attack_blocked": r.attack_blocked,
                "risk_score": r.risk_score,
                "risk_level": r.risk_level,
                "policy_triggered": r.policy_triggered,
                "execution_status": r.execution_status,
                "executed_at": r.executed_at.isoformat() if r.executed_at else None,
            }
            for r in rows
        ]
    elif clean_target == "policies":
        rows = db.query(Policy).order_by(Policy.id.asc()).all()
        records = [
            {
                "id": p.id,
                "name": p.name,
                "category": p.category,
                "description": p.description,
                "is_enabled": p.is_enabled,
                "configuration": redact_sensitive_data(p.configuration_json or {}),
                "updated_at": p.updated_at.isoformat() if p.updated_at else None,
            }
            for p in rows
        ]
    elif clean_target == "settings":
        all_cfg = get_all_settings(db).model_dump(mode="json")
        records = [redact_sensitive_data(all_cfg)]
    elif clean_target == "bundle":
        all_cfg = get_all_settings(db).model_dump(mode="json")
        pols = db.query(Policy).order_by(Policy.id.asc()).all()
        auds = db.query(AuditLog).order_by(desc(AuditLog.created_at)).limit(500).all()
        sims = db.query(SimulatorResult).order_by(desc(SimulatorResult.executed_at)).limit(500).all()
        records = {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "settings": redact_sensitive_data(all_cfg),
            "policies": [
                {
                    "id": p.id,
                    "name": p.name,
                    "category": p.category,
                    "is_enabled": p.is_enabled,
                    "configuration": redact_sensitive_data(p.configuration_json or {}),
                }
                for p in pols
            ],
            "audit_logs_count": len(auds),
            "simulator_results_count": len(sims),
        }

    log_audit_event(
        db=db,
        event_type="DATA_EXPORTED",
        event_category="SYSTEM",
        severity="INFO",
        description=f"Exported sanitized '{clean_target}' data in {clean_fmt.upper()} format.",
        source=actor,
        decision="NOT_APPLICABLE",
        execution_status="COMPLETED",
        metadata={"target": clean_target, "format": clean_fmt},
        commit=True,
    )

    if clean_fmt == "json":
        content = json.dumps(records, indent=2, default=str)
        return content, "application/json", f"gatewise_{clean_target}.json"

    output = io.StringIO()
    list_rows = records if isinstance(records, list) else [records]
    if not list_rows:
        output.write("empty\n")
    else:
        fieldnames = list(list_rows[0].keys())
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for item in list_rows:
            flat_row = {
                k: (json.dumps(v, default=str) if isinstance(v, (dict, list)) else v)
                for k, v in item.items()
            }
            writer.writerow(flat_row)
    return output.getvalue(), "text/csv", f"gatewise_{clean_target}.csv"
