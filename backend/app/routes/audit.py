from typing import Optional

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.audit import AuditLog
from app.schemas.audit import (
    AuditEventDetailResponse,
    AuditEventItem,
    AuditEventsListResponse,
    AuditRelatedEventsResponse,
    AuditSessionItem,
    AuditSessionsListResponse,
    AuditStatsResponse,
)
from app.services.audit_service import (
    export_audit_events_csv,
    get_audit_stats,
    get_related_audit_events,
    query_audit_events,
    query_audit_sessions,
    resolve_audit_event,
    resolve_audit_relationships,
    sanitize_audit_metadata,
)

router = APIRouter(prefix="/audit", tags=["Audit Trail"])


def _to_event_item(row: AuditLog, rel: Optional[dict] = None) -> AuditEventItem:
    rel_info = rel or {}
    return AuditEventItem(
        id=row.id,
        event_uid=row.event_uid or f"evt_{row.id}",
        request_id=row.request_id,
        action_id=rel_info.get("action_id") or row.action_id,
        approval_id=row.approval_id,
        conversation_id=row.conversation_id,
        user_id=row.user_id,
        event_type=row.event_type,
        event_category=row.event_category or "SECURITY",
        severity=row.severity or row.risk_level or "INFO",
        source=row.source,
        tool_name=row.tool_name,
        resource=row.resource,
        risk_score=row.risk_score,
        risk_level=row.risk_level or "INFO",
        decision=row.decision,
        execution_status=row.execution_status,
        details=row.details,
        created_at=row.created_at,
        resolved_approval_id=rel_info.get("resolved_approval_id"),
        approval_status=rel_info.get("approval_status"),
        action_decision=rel_info.get("action_decision"),
        session_status=rel_info.get("session_status"),
        email_execution_uid=rel_info.get("email_execution_uid"),
        email_delivery_status=rel_info.get("email_delivery_status"),
    )


@router.get("/events", response_model=AuditEventsListResponse)
def list_audit_events(
    search: Optional[str] = Query(default=None, max_length=200),
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    date_range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    sort_by: str = Query(default="created_at"),
    sort_order: str = Query(default="desc"),
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    """Retrieve paginated, filtered, searchable audit trail events."""
    total, rows = query_audit_events(
        db=db,
        search=search,
        category=category,
        severity=severity,
        decision=decision,
        date_range=date_range,
        start_date=start_date,
        end_date=end_date,
        sort_by=sort_by,
        sort_order=sort_order,
        limit=limit,
        offset=offset,
    )
    rel_map = resolve_audit_relationships(db, rows)
    items = [_to_event_item(r, rel_map.get(r.id)) for r in rows]
    return AuditEventsListResponse(
        total=total,
        count=len(items),
        limit=limit,
        offset=offset,
        events=items,
    )


@router.get("/sessions", response_model=AuditSessionsListResponse)
def list_audit_sessions(
    search: Optional[str] = Query(default=None, max_length=200),
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    date_range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    limit: int = Query(default=15, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    """Retrieve correlated audit sessions linked to exact approval requests and email execution records."""
    total, raw_sessions = query_audit_sessions(
        db=db,
        search=search,
        category=category,
        severity=severity,
        decision=decision,
        date_range=date_range,
        start_date=start_date,
        end_date=end_date,
        limit=limit,
        offset=offset,
    )
    items = []
    for s in raw_sessions:
        rel_map = s["rel_map"]
        ev_items = [_to_event_item(r, rel_map.get(r.id)) for r in s["rows"]]
        items.append(
            AuditSessionItem(
                session_key=s["session_key"],
                request_id=s["request_id"],
                action_id=s["action_id"],
                approval_id=s["approval_id"],
                has_approval=s["has_approval"],
                is_approvable=s["is_approvable"],
                tool_name=s["tool_name"],
                resource=s["resource"],
                source=s["source"],
                severity=s["severity"],
                risk_score=s["risk_score"],
                risk_level=s["risk_level"],
                decision=s["decision"],
                session_status=s["session_status"],
                approval_status=s["approval_status"],
                email_execution_uid=s["email_execution_uid"],
                email_delivery_status=s["email_delivery_status"],
                latest_event_uid=s["latest_event_uid"],
                summary=s["summary"],
                event_count=s["event_count"],
                started_at=s["started_at"],
                last_activity_at=s["last_activity_at"],
                events=ev_items,
            )
        )
    return AuditSessionsListResponse(
        total=total,
        count=len(items),
        limit=limit,
        offset=offset,
        sessions=items,
    )


@router.get("/stats", response_model=AuditStatsResponse)
def audit_stats(db: Session = Depends(get_db)):
    """Return real-time Audit Trail summary metrics from SQLite."""
    return AuditStatsResponse(**get_audit_stats(db))


@router.get("/export")
def export_audit_csv(
    search: Optional[str] = Query(default=None, max_length=200),
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    date_range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    """Export filtered audit trail records as a downloadable CSV without sensitive payloads."""
    csv_text = export_audit_events_csv(
        db=db,
        search=search,
        category=category,
        severity=severity,
        decision=decision,
        date_range=date_range,
        start_date=start_date,
        end_date=end_date,
    )
    return Response(
        content=csv_text,
        media_type="text/csv",
        headers={
            "Content-Disposition": 'attachment; filename="gatewise_audit_trail.csv"'
        },
    )


@router.get("/events/{event_id}", response_model=AuditEventDetailResponse)
def get_audit_event_detail(
    event_id: str,
    db: Session = Depends(get_db),
):
    """Return complete safe details for a single audit event."""
    row = resolve_audit_event(db, event_id)
    rel_map = resolve_audit_relationships(db, [row])
    base = _to_event_item(row, rel_map.get(row.id))
    safe_meta = sanitize_audit_metadata(row.metadata_json or {})
    return AuditEventDetailResponse(
        **base.model_dump(),
        metadata=safe_meta if isinstance(safe_meta, dict) else {},
    )


@router.get("/events/{event_id}/related", response_model=AuditRelatedEventsResponse)
def get_audit_event_related(
    event_id: str,
    db: Session = Depends(get_db),
):
    """Return chronologically ordered events sharing the same request, action, approval, or conversation."""
    anchor, related_rows = get_related_audit_events(db, event_id)
    rel_map = resolve_audit_relationships(db, related_rows)
    return AuditRelatedEventsResponse(
        anchor_event_id=anchor.event_uid or str(anchor.id),
        count=len(related_rows),
        events=[_to_event_item(r, rel_map.get(r.id)) for r in related_rows],
    )
