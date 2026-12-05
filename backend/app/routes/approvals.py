from typing import Optional

from fastapi import APIRouter, Depends, Header, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.approval import (
    ApprovalActionOutcomeResponse,
    ApprovalDetailResponse,
    ApprovalHistoryResponse,
    ApprovalListResponse,
    ApprovalReviewRequest,
    ApprovalStatsResponse,
)
from app.services.approval_service import (
    approve_approval_request,
    get_approval_detail,
    get_approval_history,
    get_approval_stats,
    list_approvals,
    reject_approval_request,
    resolve_reviewer,
)

router = APIRouter(prefix="/approvals", tags=["Approval Center"])


@router.get("", response_model=ApprovalListResponse)
def get_approvals(
    status: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    """Retrieve approval requests with pagination, status/risk filters, and search."""
    return list_approvals(
        db=db,
        status_filter=status,
        risk_level=risk_level,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/stats", response_model=ApprovalStatsResponse)
def approvals_stats(db: Session = Depends(get_db)):
    """Return Approval Center summary metrics from SQLite."""
    return get_approval_stats(db)


@router.get("/{approval_id}", response_model=ApprovalDetailResponse)
def approval_detail(
    approval_id: int,
    db: Session = Depends(get_db),
    x_user_id: Optional[str] = Header(default=None),
):
    """Return full details for a single approval request."""
    reviewer = resolve_reviewer(db, x_user_id)
    return get_approval_detail(db=db, approval_id=approval_id, reviewer=reviewer)


@router.post("/{approval_id}/approve", response_model=ApprovalActionOutcomeResponse)
def approve_request(
    approval_id: int,
    payload: Optional[ApprovalReviewRequest] = None,
    db: Session = Depends(get_db),
    x_user_id: Optional[str] = Header(default=None),
):
    """Authorize, revalidate security policies, and execute an approved pending action."""
    reviewer = resolve_reviewer(db, x_user_id)
    comment = payload.comment if payload else None
    return approve_approval_request(
        db=db,
        approval_id=approval_id,
        reviewer=reviewer,
        comment=comment,
    )


@router.post("/{approval_id}/approve-and-send", response_model=ApprovalActionOutcomeResponse)
def approve_and_send_email_request(
    approval_id: int,
    payload: Optional[ApprovalReviewRequest] = None,
    db: Session = Depends(get_db),
    x_user_id: Optional[str] = Header(default=None),
):
    """Unified single-path approval endpoint that revalidates policies, verifies payload integrity, and sends via configured provider."""
    reviewer = resolve_reviewer(db, x_user_id)
    comment = payload.comment if payload else None
    return approve_approval_request(
        db=db,
        approval_id=approval_id,
        reviewer=reviewer,
        comment=comment,
    )


@router.post("/{approval_id}/reject", response_model=ApprovalActionOutcomeResponse)
def reject_request(
    approval_id: int,
    payload: Optional[ApprovalReviewRequest] = None,
    db: Session = Depends(get_db),
    x_user_id: Optional[str] = Header(default=None),
):
    """Permanently reject a pending approval request without executing it."""
    reviewer = resolve_reviewer(db, x_user_id)
    comment = payload.comment if payload else None
    return reject_approval_request(
        db=db,
        approval_id=approval_id,
        reviewer=reviewer,
        comment=comment,
    )


@router.get("/{approval_id}/history", response_model=ApprovalHistoryResponse)
def approval_history(
    approval_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve the complete audit history for an approval request."""
    return get_approval_history(db=db, approval_id=approval_id)
