import csv
from datetime import datetime, timedelta, timezone
import io
import logging
from typing import Any, Dict, List, Optional, Tuple
import uuid

from fastapi import HTTPException, status
from sqlalchemy import asc, desc, or_
from sqlalchemy.orm import Session

from app.models.action import ToolAction
from app.models.approval import Approval
from app.models.audit import AuditLog
from app.models.email_execution import EmailExecution
from app.security.validator import SENSITIVE_KEY_MARKERS

logger = logging.getLogger("gatewise.audit")

AUDIT_REDACTED_KEYS = SENSITIVE_KEY_MARKERS + (
    "body",
    "email_body",
    "content",
    "file_content",
    "raw_content",
    "message_body",
    "confidential",
)

VALID_CATEGORIES = {
    "AI_ASSISTANT",
    "SECURITY",
    "APPROVAL",
    "EXECUTION",
    "SYSTEM",
    "SIMULATOR",
}
VALID_SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
VALID_DECISIONS = {"ALLOW", "BLOCK", "APPROVAL_REQUIRED", "NOT_APPLICABLE"}


def sanitize_audit_metadata(value: Any) -> Any:
    """Recursively redact secrets, credentials, file contents, and email bodies before persisting or exporting."""
    if isinstance(value, dict):
        sanitized: Dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if any(marker in key_lower for marker in AUDIT_REDACTED_KEYS):
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = sanitize_audit_metadata(v)
        return sanitized
    if isinstance(value, list):
        return [sanitize_audit_metadata(item) for item in value]
    if isinstance(value, str) and len(value) > 400:
        return value[:400] + "..."
    return value


def _normalize_severity(severity: Optional[str]) -> str:
    sev = (severity or "INFO").strip().upper()
    return sev if sev in VALID_SEVERITIES else "INFO"


def _normalize_category(category: Optional[str]) -> str:
    cat = (category or "SECURITY").strip().upper()
    return cat if cat in VALID_CATEGORIES else "SECURITY"


def _normalize_decision(decision: Optional[str]) -> str:
    dec = (decision or "NOT_APPLICABLE").strip().upper()
    if dec == "ALLOWED":
        return "ALLOW"
    if dec == "BLOCKED":
        return "BLOCK"
    return dec if dec in VALID_DECISIONS else "NOT_APPLICABLE"


def log_audit_event(
    db: Session,
    event_type: str,
    event_category: str,
    severity: str = "INFO",
    description: str = "",
    request_id: Optional[str] = None,
    action_id: Optional[int] = None,
    approval_id: Optional[int] = None,
    conversation_id: Optional[int] = None,
    user_id: Optional[int] = None,
    source: Optional[str] = None,
    tool_name: Optional[str] = None,
    resource: Optional[str] = None,
    risk_score: Optional[int] = None,
    risk_level: Optional[str] = None,
    decision: Optional[str] = None,
    execution_status: str = "NOT_EXECUTED",
    metadata: Optional[Dict[str, Any]] = None,
    commit: bool = False,
) -> Optional[AuditLog]:
    """Append-only centralized audit logger used by all GATEWISE modules."""
    norm_sev = _normalize_severity(severity)
    norm_cat = _normalize_category(event_category)
    norm_dec = _normalize_decision(decision)
    safe_meta = sanitize_audit_metadata(metadata) if metadata else None

    entry = AuditLog(
        event_uid=f"evt_{uuid.uuid4().hex[:16]}",
        request_id=request_id,
        action_id=action_id,
        approval_id=approval_id,
        conversation_id=conversation_id,
        user_id=user_id,
        event_type=event_type.strip().upper(),
        event_category=norm_cat,
        severity=norm_sev,
        source=source,
        tool_name=tool_name,
        resource=resource,
        risk_score=int(risk_score) if risk_score is not None else None,
        decision=norm_dec,
        risk_level=(risk_level or norm_sev).strip().upper(),
        details=description,
        execution_status=execution_status,
        metadata_json=safe_meta,
        created_at=datetime.now(timezone.utc),
    )
    try:
        db.add(entry)
        if commit:
            db.commit()
            db.refresh(entry)
        else:
            db.flush()
        return entry
    except Exception as exc:
        logger.error("Failed to record audit event %s: %s", event_type, exc)
        if commit:
            db.rollback()
        return None


def _parse_iso_dt(raw: Optional[str], end_of_day: bool = False) -> Optional[datetime]:
    if not raw or not raw.strip():
        return None
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid date format: '{raw}'. Use ISO-8601 format.",
        ) from exc

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)

    if end_of_day and len(raw.strip()) <= 10:
        dt = dt.replace(hour=23, minute=59, second=59, microsecond=999999)
    return dt


def _resolve_date_window(
    date_range: Optional[str],
    start_date: Optional[str],
    end_date: Optional[str],
) -> Tuple[Optional[datetime], Optional[datetime]]:
    now = datetime.now(timezone.utc)
    if date_range:
        dr = date_range.strip().lower()
        if dr == "today":
            start = now.replace(hour=0, minute=0, second=0, microsecond=0)
            return start, now
        if dr in ("24h", "last_24h"):
            return now - timedelta(hours=24), now
        if dr in ("7d", "last_7d"):
            return now - timedelta(days=7), now
        if dr in ("30d", "last_30d"):
            return now - timedelta(days=30), now
        if dr == "all":
            return None, None
        if dr != "custom":
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Unsupported date_range '{date_range}'.",
            )

    return _parse_iso_dt(start_date, end_of_day=False), _parse_iso_dt(
        end_date, end_of_day=True
    )


def build_filtered_audit_query(
    db: Session,
    search: Optional[str] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    decision: Optional[str] = None,
    date_range: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
):
    query = db.query(AuditLog)

    if category and category.strip().upper() != "ALL":
        cat_upper = category.strip().upper()
        if cat_upper == "TOOL_ACTIONS":
            query = query.filter(
                or_(AuditLog.action_id.isnot(None), AuditLog.tool_name.isnot(None))
            )
        elif cat_upper in VALID_CATEGORIES:
            query = query.filter(AuditLog.event_category == cat_upper)
        else:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid category filter '{category}'.",
            )

    if severity and severity.strip().upper() != "ALL":
        sev_upper = severity.strip().upper()
        if sev_upper not in VALID_SEVERITIES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid severity filter '{severity}'.",
            )
        query = query.filter(AuditLog.severity == sev_upper)

    if decision and decision.strip().upper() != "ALL":
        dec_upper = _normalize_decision(decision)
        if decision.strip().upper() not in VALID_DECISIONS and decision.strip().upper() not in ("ALLOWED", "BLOCKED"):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid decision filter '{decision}'.",
            )
        query = query.filter(AuditLog.decision == dec_upper)

    start_dt, end_dt = _resolve_date_window(date_range, start_date, end_date)
    if start_dt is not None:
        query = query.filter(AuditLog.created_at >= start_dt)
    if end_dt is not None:
        query = query.filter(AuditLog.created_at <= end_dt)

    if search and search.strip():
        raw_search = search.strip()
        pattern = f"%{raw_search}%"
        filters = [
            AuditLog.event_uid.ilike(pattern),
            AuditLog.event_type.ilike(pattern),
            AuditLog.details.ilike(pattern),
            AuditLog.tool_name.ilike(pattern),
            AuditLog.resource.ilike(pattern),
            AuditLog.source.ilike(pattern),
            AuditLog.request_id.ilike(pattern),
        ]
        if raw_search.isdigit():
            num = int(raw_search)
            filters.append(AuditLog.id == num)
            filters.append(AuditLog.action_id == num)
        query = query.filter(or_(*filters))

    return query


def query_audit_events(
    db: Session,
    search: Optional[str] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    decision: Optional[str] = None,
    date_range: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    sort_by: str = "created_at",
    sort_order: str = "desc",
    limit: int = 25,
    offset: int = 0,
) -> Tuple[int, List[AuditLog]]:
    query = build_filtered_audit_query(
        db=db,
        search=search,
        category=category,
        severity=severity,
        decision=decision,
        date_range=date_range,
        start_date=start_date,
        end_date=end_date,
    )

    sort_columns = {
        "created_at": AuditLog.created_at,
        "severity": AuditLog.severity,
        "risk_score": AuditLog.risk_score,
        "event_type": AuditLog.event_type,
        "id": AuditLog.id,
    }
    col = sort_columns.get(sort_by)
    if col is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Unsupported sort_by field '{sort_by}'.",
        )

    order_fn = asc if sort_order.lower() == "asc" else desc
    total = query.count()
    rows = (
        query.order_by(order_fn(col), order_fn(AuditLog.id))
        .offset(offset)
        .limit(limit)
        .all()
    )
    return total, rows


def get_audit_stats(db: Session) -> Dict[str, int]:
    return {
        "total_events": db.query(AuditLog).count(),
        "critical_events": db.query(AuditLog).filter(AuditLog.severity == "CRITICAL").count(),
        "high_severity_events": db.query(AuditLog).filter(AuditLog.severity == "HIGH").count(),
        "blocked_actions": db.query(ToolAction).filter(ToolAction.decision == "BLOCK").count(),
        "pending_approvals": db.query(Approval).filter(Approval.status == "PENDING").count(),
        "successful_executions": (
            db.query(AuditLog)
            .filter(AuditLog.event_type.in_(["TOOL_EXECUTION_SUCCEEDED", "EXECUTION_SUCCEEDED"]))
            .count()
        ),
    }


def resolve_audit_event(db: Session, event_id: str) -> AuditLog:
    row: Optional[AuditLog] = None
    if event_id.isdigit():
        row = db.get(AuditLog, int(event_id))
    if row is None:
        row = db.query(AuditLog).filter(AuditLog.event_uid == event_id).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Audit event '{event_id}' not found.",
        )
    return row


def get_related_audit_events(db: Session, event_id: str) -> Tuple[AuditLog, List[AuditLog]]:
    anchor = resolve_audit_event(db, event_id)
    conditions = []
    if anchor.request_id:
        conditions.append(AuditLog.request_id == anchor.request_id)
    if anchor.action_id is not None:
        conditions.append(AuditLog.action_id == anchor.action_id)
    if anchor.approval_id is not None:
        conditions.append(AuditLog.approval_id == anchor.approval_id)
    if anchor.conversation_id is not None:
        conditions.append(AuditLog.conversation_id == anchor.conversation_id)

    if not conditions:
        return anchor, [anchor]

    related = (
        db.query(AuditLog)
        .filter(or_(*conditions))
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
        .all()
    )
    return anchor, related


def resolve_audit_relationships(
    db: Session,
    rows: List[AuditLog],
) -> Dict[int, Dict[str, Any]]:
    """
    Resolve exact Approval, ToolAction, and EmailExecution relationships for each AuditLog row
    strictly via explicit foreign/correlation keys (approval_id, action_id, request_id) without
    ever guessing from timestamps or list order.
    """
    if not rows:
        return {}

    approval_ids = {r.approval_id for r in rows if r.approval_id is not None}
    action_ids = {r.action_id for r in rows if r.action_id is not None}
    request_ids = {r.request_id for r in rows if r.request_id}

    actions_by_id: Dict[int, ToolAction] = {}
    actions_by_req: Dict[str, ToolAction] = {}
    if action_ids or request_ids:
        conds = []
        if action_ids:
            conds.append(ToolAction.id.in_(action_ids))
        if request_ids:
            conds.append(ToolAction.request_id.in_(request_ids))
        for act in db.query(ToolAction).filter(or_(*conds)).all():
            actions_by_id[act.id] = act
            if act.request_id:
                actions_by_req[act.request_id] = act

    all_action_ids = set(action_ids) | set(actions_by_id.keys())
    approvals_by_id: Dict[int, Approval] = {}
    approvals_by_action: Dict[int, Approval] = {}
    if approval_ids or all_action_ids:
        app_conds = []
        if approval_ids:
            app_conds.append(Approval.id.in_(approval_ids))
        if all_action_ids:
            app_conds.append(Approval.action_id.in_(all_action_ids))
        for app_row in db.query(Approval).filter(or_(*app_conds)).all():
            approvals_by_id[app_row.id] = app_row
            if app_row.action_id is not None:
                approvals_by_action[app_row.action_id] = app_row

    email_by_app: Dict[int, EmailExecution] = {}
    email_by_act: Dict[int, EmailExecution] = {}
    email_by_req: Dict[str, EmailExecution] = {}
    all_app_ids = set(approval_ids) | set(approvals_by_id.keys())
    if all_app_ids or all_action_ids or request_ids:
        em_conds = []
        if all_app_ids:
            em_conds.append(EmailExecution.approval_id.in_(all_app_ids))
        if all_action_ids:
            em_conds.append(EmailExecution.action_id.in_(all_action_ids))
        if request_ids:
            em_conds.append(EmailExecution.request_id.in_(request_ids))
        for em in db.query(EmailExecution).filter(or_(*em_conds)).order_by(EmailExecution.id.desc()).all():
            if em.approval_id is not None and em.approval_id not in email_by_app:
                email_by_app[em.approval_id] = em
            if em.action_id is not None and em.action_id not in email_by_act:
                email_by_act[em.action_id] = em
            if em.request_id and em.request_id not in email_by_req:
                email_by_req[em.request_id] = em

    now = datetime.now(timezone.utc)
    resolved: Dict[int, Dict[str, Any]] = {}
    for row in rows:
        act = actions_by_id.get(row.action_id) if row.action_id is not None else None
        if act is None and row.request_id:
            act = actions_by_req.get(row.request_id)

        app_row = approvals_by_id.get(row.approval_id) if row.approval_id is not None else None
        if app_row is None and act is not None:
            app_row = approvals_by_action.get(act.id)
        if app_row is not None and act is None and app_row.action_id is not None:
            act = actions_by_id.get(app_row.action_id) or db.get(ToolAction, app_row.action_id)

        em = None
        if app_row is not None:
            em = email_by_app.get(app_row.id)
        if em is None and act is not None:
            em = email_by_act.get(act.id)
        if em is None and row.request_id:
            em = email_by_req.get(row.request_id)

        act_decision = act.decision if act is not None else row.decision
        app_status = app_row.status if app_row is not None else None
        if app_row is not None and app_status == "PENDING" and app_row.expires_at is not None:
            exp = app_row.expires_at.replace(tzinfo=timezone.utc) if app_row.expires_at.tzinfo is None else app_row.expires_at
            if exp <= now:
                app_status = "EXPIRED"

        em_status = em.execution_status if em is not None else None

        # Mandatory BLOCK (or revalidation-blocked) sessions must NEVER navigate as approvable
        if act_decision == "BLOCK" or (em_status == "BLOCKED") or (row.decision == "BLOCK" and app_row is None):
            sess_status = "BLOCKED"
            resolved_app_id = None
        elif em_status == "SENT":
            sess_status = "SENT"
            resolved_app_id = app_row.id if app_row is not None else None
        elif em_status in ("FAILED", "DELIVERY_UNKNOWN"):
            sess_status = em_status
            resolved_app_id = app_row.id if app_row is not None else None
        elif app_status == "PENDING":
            sess_status = "PENDING_APPROVAL"
            resolved_app_id = app_row.id if app_row is not None else None
        elif app_status in ("APPROVED", "EXECUTING", "EXECUTED", "REJECTED", "EXPIRED"):
            sess_status = app_status
            resolved_app_id = app_row.id if app_row is not None else None
        elif app_status == "EXECUTION_FAILED":
            sess_status = "FAILED"
            resolved_app_id = app_row.id if app_row is not None else None
        elif act_decision == "APPROVAL_REQUIRED" or row.decision == "APPROVAL_REQUIRED":
            sess_status = "APPROVAL_REQUIRED"
            resolved_app_id = app_row.id if app_row is not None else None
        elif act_decision == "ALLOW" or row.decision == "ALLOW":
            sess_status = "ALLOWED"
            resolved_app_id = None
        else:
            sess_status = "INFO"
            resolved_app_id = None

        resolved[row.id] = {
            "resolved_approval_id": resolved_app_id,
            "approval_status": app_status,
            "action_id": act.id if act is not None else row.action_id,
            "action_decision": act_decision,
            "session_status": sess_status,
            "email_execution_uid": em.execution_uid if em is not None else None,
            "email_delivery_status": em_status,
        }

    return resolved


def query_audit_sessions(
    db: Session,
    search: Optional[str] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    decision: Optional[str] = None,
    date_range: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    limit: int = 20,
    offset: int = 0,
) -> Tuple[int, List[Dict[str, Any]]]:
    """Group audit events into correlated sessions with exact approval and email execution bindings."""
    filtered_rows = (
        build_filtered_audit_query(
            db=db,
            search=search,
            category=category,
            severity=severity,
            decision=decision,
            date_range=date_range,
            start_date=start_date,
            end_date=end_date,
        )
        .order_by(desc(AuditLog.created_at), desc(AuditLog.id))
        .limit(1500)
        .all()
    )

    if not filtered_rows:
        return 0, []

    ordered_keys: List[str] = []
    seen_keys = set()
    req_keys: set = set()
    act_keys: set = set()
    app_keys: set = set()

    def _session_key(r: AuditLog) -> str:
        if r.request_id:
            return f"req:{r.request_id}"
        if r.action_id is not None:
            return f"act:{r.action_id}"
        if r.approval_id is not None:
            return f"app:{r.approval_id}"
        return f"evt:{r.id}"

    for r in filtered_rows:
        key = _session_key(r)
        if key not in seen_keys:
            seen_keys.add(key)
            ordered_keys.append(key)
        if r.request_id:
            req_keys.add(r.request_id)
        if r.action_id is not None:
            act_keys.add(r.action_id)
        if r.approval_id is not None:
            app_keys.add(r.approval_id)

    total = len(ordered_keys)
    page_keys = ordered_keys[offset : offset + limit]
    if not page_keys:
        return total, []

    page_key_set = set(page_keys)
    page_req_keys = {k[4:] for k in page_keys if k.startswith("req:")}
    page_act_keys = {int(k[4:]) for k in page_keys if k.startswith("act:")}
    page_app_keys = {int(k[4:]) for k in page_keys if k.startswith("app:")}
    page_evt_keys = {int(k[4:]) for k in page_keys if k.startswith("evt:")}

    expand_conds = []
    if page_req_keys:
        expand_conds.append(AuditLog.request_id.in_(page_req_keys))
    if page_act_keys:
        expand_conds.append(AuditLog.action_id.in_(page_act_keys))
    if page_app_keys:
        expand_conds.append(AuditLog.approval_id.in_(page_app_keys))
    if page_evt_keys:
        expand_conds.append(AuditLog.id.in_(page_evt_keys))

    all_session_rows = (
        db.query(AuditLog)
        .filter(or_(*expand_conds))
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
        .all()
    )
    rel_map = resolve_audit_relationships(db, all_session_rows)

    grouped_events: Dict[str, List[AuditLog]] = {k: [] for k in page_keys}
    for r in all_session_rows:
        k = _session_key(r)
        if k in page_key_set:
            grouped_events[k].append(r)

    sev_rank = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
    sessions_out: List[Dict[str, Any]] = []
    for k in page_keys:
        evs = grouped_events.get(k, [])
        if not evs:
            continue
        latest = evs[-1]
        # Prefer event carrying full action/approval correlation metadata
        anchor = next(
            (e for e in reversed(evs) if rel_map.get(e.id, {}).get("resolved_approval_id") is not None),
            None,
        ) or next((e for e in reversed(evs) if e.tool_name), latest)
        rel = rel_map.get(anchor.id, {})

        best_sev = max((e.severity or "INFO" for e in evs), key=lambda s: sev_rank.get(s, 0))
        scores = [e.risk_score for e in evs if e.risk_score is not None]
        max_score = max(scores) if scores else None
        tool_name = next((e.tool_name for e in reversed(evs) if e.tool_name), None)
        resource = next((e.resource for e in reversed(evs) if e.resource), None)
        source = next((e.source for e in evs if e.source), None)
        resolved_app_id = rel.get("resolved_approval_id")
        sess_status = rel.get("session_status") or "INFO"
        act_decision = rel.get("action_decision") or latest.decision

        sessions_out.append(
            {
                "session_key": k,
                "request_id": anchor.request_id,
                "action_id": rel.get("action_id") or anchor.action_id,
                "approval_id": resolved_app_id,
                "has_approval": resolved_app_id is not None,
                "is_approvable": resolved_app_id is not None and rel.get("approval_status") == "PENDING" and sess_status != "BLOCKED",
                "tool_name": tool_name,
                "resource": resource,
                "source": source,
                "severity": best_sev,
                "risk_score": max_score,
                "risk_level": anchor.risk_level or best_sev,
                "decision": act_decision or "NOT_APPLICABLE",
                "session_status": sess_status,
                "approval_status": rel.get("approval_status"),
                "email_execution_uid": rel.get("email_execution_uid"),
                "email_delivery_status": rel.get("email_delivery_status"),
                "latest_event_uid": latest.event_uid or f"evt_{latest.id}",
                "summary": anchor.details or latest.details,
                "event_count": len(evs),
                "started_at": evs[0].created_at,
                "last_activity_at": latest.created_at,
                "rows": evs,
                "rel_map": rel_map,
            }
        )

    return total, sessions_out


def export_audit_events_csv(
    db: Session,
    search: Optional[str] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    decision: Optional[str] = None,
    date_range: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
) -> str:
    query = build_filtered_audit_query(
        db=db,
        search=search,
        category=category,
        severity=severity,
        decision=decision,
        date_range=date_range,
        start_date=start_date,
        end_date=end_date,
    )
    rows = query.order_by(desc(AuditLog.created_at), desc(AuditLog.id)).limit(5000).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "event_id",
            "timestamp_utc",
            "event_type",
            "category",
            "severity",
            "source",
            "tool_name",
            "risk_score",
            "security_decision",
            "execution_status",
            "action_id",
            "approval_id",
            "conversation_id",
            "description",
        ]
    )

    for row in rows:
        ts = row.created_at.astimezone(timezone.utc).isoformat() if row.created_at else ""
        writer.writerow(
            [
                row.event_uid or str(row.id),
                ts,
                row.event_type,
                row.event_category,
                row.severity,
                row.source or "",
                row.tool_name or "",
                row.risk_score if row.risk_score is not None else "",
                row.decision,
                row.execution_status,
                row.action_id if row.action_id is not None else "",
                row.approval_id if row.approval_id is not None else "",
                row.conversation_id if row.conversation_id is not None else "",
                row.details or "",
            ]
        )

    return buf.getvalue()
