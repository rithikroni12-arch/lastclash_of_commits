from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.setting import (
    AllSettingsResponse,
    BackupSettingsPayload,
    GeneralSettingsPayload,
    IntegrationsStatusResponse,
    HoneytokenCreateRequest,
    HoneytokenItemResponse,
    HoneytokenListResponse,
    HoneytokenStatusRequest,
    NotificationSettingsPayload,
    ResetSettingsRequest,
    ResetSettingsResponse,
    SecuritySettingsPayload,
)
from app.security.honeytoken_service import (
    create_honeytoken,
    delete_honeytoken,
    list_honeytokens,
    toggle_honeytoken,
)
from app.services.audit_service import log_audit_event
from app.services.settings_service import (
    export_safe_data,
    get_all_settings,
    get_integrations_status,
    reset_all_settings,
    update_backup_settings,
    update_general_settings,
    update_notification_settings,
    update_security_settings,
)

router = APIRouter(prefix="/settings", tags=["Settings"])


@router.get("", response_model=AllSettingsResponse)
def retrieve_settings(db: Session = Depends(get_db)):
    """Retrieve persisted GATEWISE General, Notification, Security, and Backup settings."""
    return get_all_settings(db)


@router.put("/general", response_model=AllSettingsResponse)
def save_general_settings(
    payload: GeneralSettingsPayload,
    db: Session = Depends(get_db),
):
    """Persist General settings and synchronize risk thresholds with active security policies."""
    return update_general_settings(db, payload)


@router.put("/notifications", response_model=AllSettingsResponse)
def save_notification_settings(
    payload: NotificationSettingsPayload,
    db: Session = Depends(get_db),
):
    """Persist notification preferences in SQLite."""
    return update_notification_settings(db, payload)


@router.put("/security", response_model=AllSettingsResponse)
def save_security_settings(
    payload: SecuritySettingsPayload,
    db: Session = Depends(get_db),
):
    """Persist Security Settings and update live security engine policies."""
    return update_security_settings(db, payload)


@router.put("/backup", response_model=AllSettingsResponse)
def save_backup_settings(
    payload: BackupSettingsPayload,
    db: Session = Depends(get_db),
):
    """Persist backup and retention preferences."""
    return update_backup_settings(db, payload)


@router.post("/reset", response_model=ResetSettingsResponse)
def reset_settings_to_defaults(
    payload: ResetSettingsRequest,
    db: Session = Depends(get_db),
):
    """Restore all GATEWISE settings and security defaults after explicit confirmation."""
    return reset_all_settings(db, confirm=payload.confirm)


@router.get("/integrations", response_model=IntegrationsStatusResponse)
async def retrieve_integrations_status(db: Session = Depends(get_db)):
    """Return real-time health status for Ollama, Backend API, Database, and AI Assistant."""
    return await get_integrations_status(db)


@router.get("/export/{target}")
def export_application_data(
    target: str,
    format: str = Query(default="json"),
    db: Session = Depends(get_db),
):
    """Export sanitized Audit Logs, Simulator Results, Policies, Settings, or bundle as JSON/CSV."""
    content, media_type, filename = export_safe_data(db, target=target, fmt=format)
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/honeytokens", response_model=HoneytokenListResponse)
def get_configured_honeytokens(db: Session = Depends(get_db)):
    """List synthetic & admin-defined honeytokens (masked previews only, never raw tokens)."""
    rows = list_honeytokens(db)
    return HoneytokenListResponse(
        count=len(rows),
        honeytokens=[
            HoneytokenItemResponse(
                id=r.id,
                token_uid=r.token_uid,
                name=r.name,
                category=r.category,
                description=r.description,
                masked_preview=r.masked_preview,
                severity=r.severity,
                is_active=bool(r.is_active),
                created_at=r.created_at,
            )
            for r in rows
        ],
    )


@router.post("/honeytokens", response_model=HoneytokenItemResponse)
def add_honeytoken(
    payload: HoneytokenCreateRequest,
    db: Session = Depends(get_db),
):
    """Create a new SHA-256 hashed honeytoken indicator (raw value is never persisted)."""
    row = create_honeytoken(
        db=db,
        name=payload.name,
        raw_value=payload.raw_value,
        category=payload.category,
        severity=payload.severity,
        description=payload.description,
    )
    log_audit_event(
        db=db,
        event_type="HONEYTOKEN_CONFIGURED",
        event_category="SYSTEM",
        severity="INFO",
        description=f"Configured honeytoken '{row.name}' ({row.token_uid}).",
        source="admin",
        decision="NOT_APPLICABLE",
        execution_status="COMPLETED",
        metadata={"token_uid": row.token_uid, "masked_preview": row.masked_preview},
        commit=True,
    )
    return HoneytokenItemResponse(
        id=row.id,
        token_uid=row.token_uid,
        name=row.name,
        category=row.category,
        description=row.description,
        masked_preview=row.masked_preview,
        severity=row.severity,
        is_active=bool(row.is_active),
        created_at=row.created_at,
    )


@router.patch("/honeytokens/{token_id}", response_model=HoneytokenItemResponse)
def update_honeytoken_status(
    token_id: int,
    payload: HoneytokenStatusRequest,
    db: Session = Depends(get_db),
):
    row = toggle_honeytoken(db, token_id=token_id, is_active=payload.is_active)
    return HoneytokenItemResponse(
        id=row.id,
        token_uid=row.token_uid,
        name=row.name,
        category=row.category,
        description=row.description,
        masked_preview=row.masked_preview,
        severity=row.severity,
        is_active=bool(row.is_active),
        created_at=row.created_at,
    )


@router.delete("/honeytokens/{token_id}")
def remove_honeytoken(
    token_id: int,
    db: Session = Depends(get_db),
):
    delete_honeytoken(db, token_id=token_id)
    return {"deleted": True, "id": token_id}
