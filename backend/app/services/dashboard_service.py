from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

from fastapi import HTTPException, status
from sqlalchemy import case, desc, func
from sqlalchemy.orm import Session

from app.database import check_db_connection
from app.models.action import ToolAction
from app.models.approval import Approval
from app.models.audit import AuditLog
from app.models.honeytoken import HoneytrapIncident
from app.models.policy import Policy
from app.models.security_event import SecurityEvent
from app.schemas.dashboard import (
    ActivityBucket,
    ApprovalBriefItem,
    ComponentHealthStatus,
    DashboardActivityResponse,
    DashboardApprovalsResponse,
    DashboardDecisionsResponse,
    DashboardHealthResponse,
    DashboardOverviewResponse,
    DashboardRecentActivityResponse,
    DashboardThreatsResponse,
    DashboardToolUsageResponse,
    DecisionDistributionItem,
    HoneytrapIncidentBrief,
    MetricComparison,
    RecentActivityItem,
    ThreatEventSummary,
    ToolUsageItem,
)
from app.services.ollama_service import check_ollama_health

VALID_RANGES = {"24h", "7d", "30d", "all"}


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _resolve_range_bounds(
    range_key: str,
) -> Tuple[str, Optional[datetime], Optional[datetime], Optional[datetime]]:
    cleaned = (range_key or "24h").strip().lower()
    if cleaned not in VALID_RANGES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid range '{range_key}'. Expected one of: 24h, 7d, 30d, all.",
        )

    now = datetime.now(timezone.utc)
    if cleaned == "all":
        return cleaned, None, None, now

    delta_map = {
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
        "30d": timedelta(days=30),
    }
    delta = delta_map[cleaned]
    start = now - delta
    prev_start = start - delta
    return cleaned, start, prev_start, now


def _build_comparison(
    current: int,
    previous: Optional[int],
    prev_period_has_data: bool,
) -> MetricComparison:
    if previous is None or not prev_period_has_data or previous == 0:
        return MetricComparison(
            available=False,
            percent_change=None,
            previous_value=previous if prev_period_has_data else None,
            label="No comparison available",
        )
    pct = round(((current - previous) / previous) * 100.0, 1)
    sign = "+" if pct > 0 else ""
    return MetricComparison(
        available=True,
        percent_change=pct,
        previous_value=previous,
        label=f"{sign}{pct}% vs prev",
    )


async def get_dashboard_health(db: Session) -> DashboardHealthResponse:
    now = datetime.now(timezone.utc)
    db_ok = check_db_connection()
    db_comp = ComponentHealthStatus(
        name="Database",
        status="OPERATIONAL" if db_ok else "OFFLINE",
        detail="SQLite connected" if db_ok else "SQLite connection check failed",
    )

    if not db_ok:
        unknown_comp = lambda n: ComponentHealthStatus(
            name=n, status="UNKNOWN", detail="Cannot verify while database is offline"
        )
        ollama_comp = unknown_comp("Ollama")
        try:
            ol = await check_ollama_health()
            ollama_comp = ComponentHealthStatus(
                name="Ollama",
                status="OPERATIONAL" if (ol.connected and ol.model_available) else ("WARNING" if ol.connected else "OFFLINE"),
                detail=f"{ol.model} ready" if (ol.connected and ol.model_available) else (ol.error or "Ollama unavailable"),
            )
        except Exception:
            pass

        return DashboardHealthResponse(
            overall_status="OFFLINE",
            backend=ComponentHealthStatus(
                name="Backend", status="DEGRADED", detail="API running without database connectivity"
            ),
            database=db_comp,
            ollama=ollama_comp,
            policy_engine=unknown_comp("Policy Engine"),
            prompt_injection_detector=unknown_comp("Prompt Injection"),
            checked_at=now,
        )

    # Policy Engine & Prompt Injection status from SQLite
    enabled_policies = db.query(Policy).filter(Policy.is_enabled.is_(True)).all()
    enabled_cats = {p.category for p in enabled_policies}
    core_policy_ok = "Tool Permissions" in enabled_cats and "Risk Rules" in enabled_cats
    policy_comp = ComponentHealthStatus(
        name="Policy Engine",
        status="OPERATIONAL" if core_policy_ok else "DEGRADED",
        detail=(
            f"{len(enabled_policies)} active policies enforced"
            if core_policy_ok
            else "Missing active Tool Permissions or Risk Rules policy (fail-closed)"
        ),
    )

    gen_policy = next((p for p in enabled_policies if p.category == "General"), None)
    pi_enabled = bool(
        gen_policy
        and isinstance(gen_policy.configuration_json, dict)
        and gen_policy.configuration_json.get("detect_prompt_injection", True)
    )
    pi_comp = ComponentHealthStatus(
        name="Prompt Injection",
        status="OPERATIONAL" if pi_enabled else "WARNING",
        detail=(
            "Deterministic injection detection active"
            if pi_enabled
            else "Prompt injection detection disabled in General policy"
        ),
    )

    # Ollama live connectivity
    try:
        ol = await check_ollama_health()
        if ol.connected and ol.model_available:
            ollama_comp = ComponentHealthStatus(
                name="Ollama",
                status="OPERATIONAL",
                detail=f"{ol.model} connected",
            )
        elif ol.connected:
            ollama_comp = ComponentHealthStatus(
                name="Ollama",
                status="WARNING",
                detail=ol.error or f"Model {ol.model} missing",
            )
        else:
            ollama_comp = ComponentHealthStatus(
                name="Ollama",
                status="OFFLINE",
                detail=ol.error or "Ollama unreachable",
            )
    except Exception:
        ollama_comp = ComponentHealthStatus(
            name="Ollama",
            status="UNKNOWN",
            detail="Failed to inspect Ollama status",
        )

    backend_comp = ComponentHealthStatus(
        name="Backend",
        status="OPERATIONAL",
        detail="FastAPI security API running",
    )

    if not core_policy_ok:
        overall = "DEGRADED"
    elif ollama_comp.status in ("OFFLINE", "WARNING") or pi_comp.status == "WARNING":
        overall = "WARNING"
    else:
        overall = "OPERATIONAL"

    return DashboardHealthResponse(
        overall_status=overall,
        backend=backend_comp,
        database=db_comp,
        ollama=ollama_comp,
        policy_engine=policy_comp,
        prompt_injection_detector=pi_comp,
        checked_at=now,
    )


def _count_action_metrics(
    db: Session,
    start: Optional[datetime],
    end: Optional[datetime],
) -> Dict[str, int]:
    q = db.query(
        func.count(ToolAction.id).label("total"),
        func.coalesce(func.sum(case((ToolAction.decision == "ALLOW", 1), else_=0)), 0).label("allowed"),
        func.coalesce(func.sum(case((ToolAction.decision == "BLOCK", 1), else_=0)), 0).label("blocked"),
        func.coalesce(
            func.sum(
                case(
                    (
                        (ToolAction.execution_status == "EXECUTED")
                        & (ToolAction.decision.in_(["ALLOW", "APPROVAL_REQUIRED"])),
                        1,
                    ),
                    else_=0,
                )
            ),
            0,
        ).label("executed"),
        func.coalesce(func.sum(case((ToolAction.execution_status == "FAILED", 1), else_=0)), 0).label("failed"),
    )
    if start is not None:
        q = q.filter(ToolAction.created_at >= start)
    if end is not None:
        q = q.filter(ToolAction.created_at < end)

    row = q.one()
    return {
        "total": int(row.total or 0),
        "allowed": int(row.allowed or 0),
        "blocked": int(row.blocked or 0),
        "executed": int(row.executed or 0),
        "failed": int(row.failed or 0),
    }


def _count_security_event_metrics(
    db: Session,
    start: Optional[datetime],
    end: Optional[datetime],
) -> Dict[str, int]:
    q = db.query(
        func.count(SecurityEvent.id).label("total_events"),
        func.coalesce(
            func.sum(
                case(
                    (SecurityEvent.event_type.in_(["PROMPT_INJECTION", "PROMPT_INJECTION_DETECTED"]), 1),
                    else_=0,
                )
            ),
            0,
        ).label("injections"),
        func.coalesce(func.sum(case((SecurityEvent.severity == "CRITICAL", 1), else_=0)), 0).label("critical"),
    )
    if start is not None:
        q = q.filter(SecurityEvent.created_at >= start)
    if end is not None:
        q = q.filter(SecurityEvent.created_at < end)

    row = q.one()
    return {
        "total_events": int(row.total_events or 0),
        "injections": int(row.injections or 0),
        "critical": int(row.critical or 0),
    }


async def get_dashboard_overview(db: Session, range_key: str = "24h") -> DashboardOverviewResponse:
    cleaned_range, start, prev_start, now = _resolve_range_bounds(range_key)

    cur_actions = _count_action_metrics(db, start, None)
    cur_events = _count_security_event_metrics(db, start, None)
    pending_approvals = db.query(func.count(Approval.id)).filter(Approval.status == "PENDING").scalar() or 0

    if prev_start is not None and start is not None:
        prev_actions = _count_action_metrics(db, prev_start, start)
        prev_events = _count_security_event_metrics(db, prev_start, start)
        has_prev_actions = prev_actions["total"] > 0
        has_prev_events = prev_events["total_events"] > 0
    else:
        prev_actions = {"total": 0, "allowed": 0, "blocked": 0}
        prev_events = {"injections": 0, "critical": 0}
        has_prev_actions = False
        has_prev_events = False

    health = await get_dashboard_health(db)

    ht_q = db.query(HoneytrapIncident).filter(
        HoneytrapIncident.incident_type.in_(["HONEYTOKEN_EXPOSURE_ATTEMPT", "REVOKED_TOKEN_ATTEMPT"])
    )
    if start is not None:
        ht_q = ht_q.filter(HoneytrapIncident.detected_at >= start)
    ht_rows = ht_q.order_by(desc(HoneytrapIncident.detected_at), desc(HoneytrapIncident.id)).all()
    ht_exposure_cnt = len(ht_rows)
    ht_blocked_cnt = sum(1 for h in ht_rows if h.decision == "BLOCK")
    ht_critical_cnt = sum(1 for h in ht_rows if h.severity == "CRITICAL" and h.decision == "BLOCK")
    latest_ht = [
        HoneytrapIncidentBrief(
            incident_uid=h.incident_uid,
            matched_token_name=h.matched_token_name,
            severity=h.severity,
            attempted_tool=h.attempted_tool,
            decision=h.decision,
            audit_event_uid=h.audit_event_uid,
            detected_at=h.detected_at,
        )
        for h in ht_rows[:5]
    ]

    return DashboardOverviewResponse(
        range=cleaned_range,
        overall_status=health.overall_status,
        total_actions=cur_actions["total"],
        allowed_actions=cur_actions["allowed"],
        blocked_actions=cur_actions["blocked"],
        pending_approvals=int(pending_approvals),
        prompt_injection_attempts=cur_events["injections"],
        critical_security_events=cur_events["critical"],
        successful_executions=cur_actions["executed"],
        failed_executions=cur_actions["failed"],
        honeytoken_exposure_attempts=ht_exposure_cnt,
        blocked_honeytoken_incidents=ht_blocked_cnt,
        critical_honeytrap_alerts=ht_critical_cnt,
        latest_honeytrap_incidents=latest_ht,
        total_actions_comparison=_build_comparison(cur_actions["total"], prev_actions["total"], has_prev_actions),
        allowed_actions_comparison=_build_comparison(cur_actions["allowed"], prev_actions["allowed"], has_prev_actions),
        blocked_actions_comparison=_build_comparison(cur_actions["blocked"], prev_actions["blocked"], has_prev_actions),
        prompt_injection_comparison=_build_comparison(cur_events["injections"], prev_events["injections"], has_prev_events),
        critical_events_comparison=_build_comparison(cur_events["critical"], prev_events["critical"], has_prev_events),
        generated_at=now,
    )


def get_dashboard_activity(db: Session, range_key: str = "24h") -> DashboardActivityResponse:
    cleaned_range, start, _, now = _resolve_range_bounds(range_key)

    q = db.query(ToolAction.created_at, ToolAction.decision)
    if start is not None:
        q = q.filter(ToolAction.created_at >= start)
    rows = q.all()

    if cleaned_range == "24h":
        grouping = "hourly"
        base_hour = (now - timedelta(hours=23)).replace(minute=0, second=0, microsecond=0)
        buckets_map: Dict[datetime, Dict[str, int]] = {}
        ordered_keys: List[datetime] = []
        for i in range(24):
            dt_key = base_hour + timedelta(hours=i)
            ordered_keys.append(dt_key)
            buckets_map[dt_key] = {"allowed": 0, "blocked": 0, "approval_required": 0}

        for created_at, decision in rows:
            utc_dt = _ensure_utc(created_at)
            if utc_dt is None:
                continue
            bucket_dt = utc_dt.replace(minute=0, second=0, microsecond=0)
            if bucket_dt in buckets_map:
                if decision == "ALLOW":
                    buckets_map[bucket_dt]["allowed"] += 1
                elif decision == "BLOCK":
                    buckets_map[bucket_dt]["blocked"] += 1
                elif decision == "APPROVAL_REQUIRED":
                    buckets_map[bucket_dt]["approval_required"] += 1

        buckets = [
            ActivityBucket(
                label=dt.strftime("%H:%M"),
                timestamp=dt.isoformat(),
                allowed=buckets_map[dt]["allowed"],
                blocked=buckets_map[dt]["blocked"],
                approval_required=buckets_map[dt]["approval_required"],
            )
            for dt in ordered_keys
        ]
        return DashboardActivityResponse(
            range=cleaned_range,
            grouping=grouping,
            total_points=len(buckets),
            buckets=buckets,
        )

    # Daily grouping for 7d, 30d, or all
    grouping = "daily"
    if cleaned_range == "7d":
        days = 7
        start_day = (now - timedelta(days=days - 1)).date()
    elif cleaned_range == "30d":
        days = 30
        start_day = (now - timedelta(days=days - 1)).date()
    else:
        if rows:
            earliest = min((_ensure_utc(r[0]) for r in rows if r[0] is not None), default=now)
            span = max(7, min(60, (now.date() - earliest.date()).days + 1))
        else:
            span = 7
        days = span
        start_day = (now - timedelta(days=days - 1)).date()

    day_map: Dict[object, Dict[str, int]] = {}
    ordered_days = []
    for i in range(days):
        d = start_day + timedelta(days=i)
        ordered_days.append(d)
        day_map[d] = {"allowed": 0, "blocked": 0, "approval_required": 0}

    for created_at, decision in rows:
        utc_dt = _ensure_utc(created_at)
        if utc_dt is None:
            continue
        d_key = utc_dt.date()
        if d_key in day_map:
            if decision == "ALLOW":
                day_map[d_key]["allowed"] += 1
            elif decision == "BLOCK":
                day_map[d_key]["blocked"] += 1
            elif decision == "APPROVAL_REQUIRED":
                day_map[d_key]["approval_required"] += 1

    buckets = [
        ActivityBucket(
            label=d.strftime("%b %d"),
            timestamp=datetime(d.year, d.month, d.day, tzinfo=timezone.utc).isoformat(),
            allowed=day_map[d]["allowed"],
            blocked=day_map[d]["blocked"],
            approval_required=day_map[d]["approval_required"],
        )
        for d in ordered_days
    ]
    return DashboardActivityResponse(
        range=cleaned_range,
        grouping=grouping,
        total_points=len(buckets),
        buckets=buckets,
    )


def get_dashboard_threats(
    db: Session,
    range_key: str = "24h",
    limit: int = 8,
) -> DashboardThreatsResponse:
    cleaned_range, start, _, _ = _resolve_range_bounds(range_key)

    ev_q = db.query(SecurityEvent)
    act_q = db.query(ToolAction)
    if start is not None:
        ev_q = ev_q.filter(SecurityEvent.created_at >= start)
        act_q = act_q.filter(ToolAction.created_at >= start)

    injections = (
        ev_q.filter(SecurityEvent.event_type.in_(["PROMPT_INJECTION", "PROMPT_INJECTION_DETECTED"]))
        .count()
    )
    unknown_tools = ev_q.filter(SecurityEvent.event_type == "UNKNOWN_TOOL").count()
    crit_actions = act_q.filter(ToolAction.risk_level == "CRITICAL").count()
    high_actions = act_q.filter(ToolAction.risk_level == "HIGH").count()
    blocked_actions = act_q.filter(ToolAction.decision == "BLOCK").count()

    threat_events = (
        ev_q.filter(
            SecurityEvent.status.in_(["BLOCKED", "OPEN"])
            | SecurityEvent.severity.in_(["HIGH", "CRITICAL"])
            | SecurityEvent.event_type.in_(["PROMPT_INJECTION", "PROMPT_INJECTION_DETECTED", "UNKNOWN_TOOL"])
        )
        .order_by(desc(SecurityEvent.created_at), desc(SecurityEvent.id))
        .limit(limit)
        .all()
    )

    action_ids = [ev.action_id for ev in threat_events if ev.action_id is not None]
    actions_map: Dict[int, ToolAction] = {}
    audit_uid_map: Dict[int, str] = {}
    if action_ids:
        for act in db.query(ToolAction).filter(ToolAction.id.in_(action_ids)).all():
            actions_map[act.id] = act
        for aud in (
            db.query(AuditLog)
            .filter(AuditLog.action_id.in_(action_ids))
            .order_by(desc(AuditLog.id))
            .all()
        ):
            if aud.action_id is not None and aud.action_id not in audit_uid_map and aud.event_uid:
                audit_uid_map[aud.action_id] = aud.event_uid

    recent_list: List[ThreatEventSummary] = []
    for ev in threat_events:
        linked_action = actions_map.get(ev.action_id) if ev.action_id else None
        recent_list.append(
            ThreatEventSummary(
                id=ev.id,
                event_type=ev.event_type,
                severity=ev.severity,
                description=ev.description or ev.title,
                tool_name=linked_action.tool_name if linked_action else None,
                decision=linked_action.decision if linked_action else ("BLOCK" if ev.status == "BLOCKED" else None),
                audit_event_uid=audit_uid_map.get(ev.action_id) if ev.action_id else None,
                created_at=ev.created_at,
            )
        )

    return DashboardThreatsResponse(
        range=cleaned_range,
        prompt_injection_attempts=injections,
        critical_risk_actions=crit_actions,
        high_risk_actions=high_actions,
        unknown_tool_attempts=unknown_tools,
        blocked_actions=blocked_actions,
        recent_threats=recent_list,
    )


def get_dashboard_tool_usage(db: Session, range_key: str = "24h") -> DashboardToolUsageResponse:
    cleaned_range, start, _, _ = _resolve_range_bounds(range_key)

    q = db.query(
        ToolAction.tool_name.label("tool_name"),
        func.count(ToolAction.id).label("total_calls"),
        func.coalesce(func.sum(case((ToolAction.decision == "ALLOW", 1), else_=0)), 0).label("allowed_count"),
        func.coalesce(func.sum(case((ToolAction.decision == "BLOCK", 1), else_=0)), 0).label("blocked_count"),
        func.coalesce(func.sum(case((ToolAction.decision == "APPROVAL_REQUIRED", 1), else_=0)), 0).label("approval_count"),
        func.coalesce(
            func.sum(
                case(
                    (
                        (ToolAction.execution_status == "EXECUTED")
                        & (ToolAction.decision.in_(["ALLOW", "APPROVAL_REQUIRED"])),
                        1,
                    ),
                    else_=0,
                )
            ),
            0,
        ).label("executed_count"),
        func.coalesce(func.sum(case((ToolAction.execution_status == "FAILED", 1), else_=0)), 0).label("failed_count"),
    )
    if start is not None:
        q = q.filter(ToolAction.created_at >= start)

    rows = q.group_by(ToolAction.tool_name).order_by(desc("total_calls"), ToolAction.tool_name.asc()).all()

    tools = [
        ToolUsageItem(
            tool_name=r.tool_name,
            total_calls=int(r.total_calls or 0),
            allowed_count=int(r.allowed_count or 0),
            blocked_count=int(r.blocked_count or 0),
            approval_required_count=int(r.approval_count or 0),
            executed_count=int(r.executed_count or 0),
            failed_count=int(r.failed_count or 0),
        )
        for r in rows
    ]
    return DashboardToolUsageResponse(range=cleaned_range, count=len(tools), tools=tools)


def get_dashboard_recent_activity(db: Session, limit: int = 12) -> DashboardRecentActivityResponse:
    rows = (
        db.query(AuditLog)
        .order_by(desc(AuditLog.created_at), desc(AuditLog.id))
        .limit(limit)
        .all()
    )
    events = [
        RecentActivityItem(
            id=r.id,
            event_uid=r.event_uid or str(r.id),
            event_type=r.event_type,
            event_category=r.event_category or "SECURITY",
            severity=r.severity or r.risk_level or "INFO",
            decision=r.decision,
            tool_name=r.tool_name,
            description=r.details or r.event_type,
            execution_status=r.execution_status,
            created_at=r.created_at,
        )
        for r in rows
    ]
    return DashboardRecentActivityResponse(count=len(events), events=events)


def get_dashboard_approvals(db: Session) -> DashboardApprovalsResponse:
    pending_count = db.query(Approval).filter(Approval.status == "PENDING").count()
    approved_count = db.query(Approval).filter(Approval.status == "APPROVED").count()
    rejected_count = db.query(Approval).filter(Approval.status == "REJECTED").count()
    executed_count = db.query(Approval).filter(Approval.status == "EXECUTED").count()

    def _to_brief(row: Approval) -> ApprovalBriefItem:
        act = row.action
        return ApprovalBriefItem(
            id=row.id,
            tool_name=act.tool_name if act else "unknown",
            resource=act.resource if act else None,
            risk_level=row.risk_level,
            status=row.status,
            requested_at=row.requested_at,
            reviewed_at=row.reviewed_at,
        )

    oldest_row = (
        db.query(Approval)
        .filter(Approval.status == "PENDING")
        .order_by(Approval.requested_at.asc(), Approval.id.asc())
        .first()
    )
    pending_rows = (
        db.query(Approval)
        .filter(Approval.status == "PENDING")
        .order_by(desc(Approval.requested_at), desc(Approval.id))
        .limit(5)
        .all()
    )
    approved_rows = (
        db.query(Approval)
        .filter(Approval.status.in_(["APPROVED", "EXECUTED"]))
        .order_by(desc(Approval.reviewed_at), desc(Approval.id))
        .limit(5)
        .all()
    )
    rejected_rows = (
        db.query(Approval)
        .filter(Approval.status == "REJECTED")
        .order_by(desc(Approval.reviewed_at), desc(Approval.id))
        .limit(5)
        .all()
    )

    return DashboardApprovalsResponse(
        pending_count=pending_count,
        approved_count=approved_count,
        rejected_count=rejected_count,
        executed_count=executed_count,
        oldest_pending=_to_brief(oldest_row) if oldest_row else None,
        pending_items=[_to_brief(r) for r in pending_rows],
        recently_approved=[_to_brief(r) for r in approved_rows],
        recently_rejected=[_to_brief(r) for r in rejected_rows],
    )


def get_dashboard_decisions(db: Session, range_key: str = "24h") -> DashboardDecisionsResponse:
    cleaned_range, start, _, _ = _resolve_range_bounds(range_key)

    q = db.query(ToolAction.decision, func.count(ToolAction.id))
    if start is not None:
        q = q.filter(ToolAction.created_at >= start)
    grouped = q.group_by(ToolAction.decision).all()

    counts = {"ALLOW": 0, "BLOCK": 0, "APPROVAL_REQUIRED": 0}
    other_count = 0
    for dec, cnt in grouped:
        if dec in counts:
            counts[dec] += int(cnt or 0)
        else:
            other_count += int(cnt or 0)

    valid_total = sum(counts.values())
    total_actions = valid_total + other_count

    distribution = [
        DecisionDistributionItem(
            decision=key,
            count=counts[key],
            percentage=round((counts[key] / valid_total) * 100.0, 1) if valid_total > 0 else 0.0,
        )
        for key in ("ALLOW", "BLOCK", "APPROVAL_REQUIRED")
    ]
    return DashboardDecisionsResponse(
        range=cleaned_range,
        total_actions=total_actions,
        other_count=other_count,
        distribution=distribution,
    )
