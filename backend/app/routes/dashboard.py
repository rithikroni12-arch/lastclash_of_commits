from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.dashboard import (
    DashboardActivityResponse,
    DashboardApprovalsResponse,
    DashboardDecisionsResponse,
    DashboardHealthResponse,
    DashboardOverviewResponse,
    DashboardRecentActivityResponse,
    DashboardThreatsResponse,
    DashboardToolUsageResponse,
)
from app.services.dashboard_service import (
    get_dashboard_activity,
    get_dashboard_approvals,
    get_dashboard_decisions,
    get_dashboard_health,
    get_dashboard_overview,
    get_dashboard_recent_activity,
    get_dashboard_threats,
    get_dashboard_tool_usage,
)

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/overview", response_model=DashboardOverviewResponse)
async def dashboard_overview(
    range: str = Query(default="24h", pattern="^(24h|7d|30d|all)$"),
    db: Session = Depends(get_db),
) -> DashboardOverviewResponse:
    return await get_dashboard_overview(db=db, range_key=range)


@router.get("/activity", response_model=DashboardActivityResponse)
def dashboard_activity(
    range: str = Query(default="24h", pattern="^(24h|7d|30d|all)$"),
    db: Session = Depends(get_db),
) -> DashboardActivityResponse:
    return get_dashboard_activity(db=db, range_key=range)


@router.get("/threats", response_model=DashboardThreatsResponse)
def dashboard_threats(
    range: str = Query(default="24h", pattern="^(24h|7d|30d|all)$"),
    limit: int = Query(default=8, ge=1, le=50),
    db: Session = Depends(get_db),
) -> DashboardThreatsResponse:
    return get_dashboard_threats(db=db, range_key=range, limit=limit)


@router.get("/tool-usage", response_model=DashboardToolUsageResponse)
def dashboard_tool_usage(
    range: str = Query(default="24h", pattern="^(24h|7d|30d|all)$"),
    db: Session = Depends(get_db),
) -> DashboardToolUsageResponse:
    return get_dashboard_tool_usage(db=db, range_key=range)


@router.get("/recent-activity", response_model=DashboardRecentActivityResponse)
def dashboard_recent_activity(
    limit: int = Query(default=12, ge=1, le=50),
    db: Session = Depends(get_db),
) -> DashboardRecentActivityResponse:
    return get_dashboard_recent_activity(db=db, limit=limit)


@router.get("/health", response_model=DashboardHealthResponse)
async def dashboard_health(
    db: Session = Depends(get_db),
) -> DashboardHealthResponse:
    return await get_dashboard_health(db=db)


@router.get("/approvals", response_model=DashboardApprovalsResponse)
def dashboard_approvals(
    db: Session = Depends(get_db),
) -> DashboardApprovalsResponse:
    return get_dashboard_approvals(db=db)


@router.get("/decisions", response_model=DashboardDecisionsResponse)
def dashboard_decisions(
    range: str = Query(default="24h", pattern="^(24h|7d|30d|all)$"),
    db: Session = Depends(get_db),
) -> DashboardDecisionsResponse:
    return get_dashboard_decisions(db=db, range_key=range)
