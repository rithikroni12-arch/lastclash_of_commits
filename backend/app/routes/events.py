from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.routes.security import fetch_security_events
from app.schemas.security import SecurityEventsListResponse

router = APIRouter(tags=["Events"])


@router.get("/events", response_model=SecurityEventsListResponse)
def get_events(
    limit: int = Query(default=25, ge=1, le=200),
    severity: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    """Expose security events at GET /api/events from SQLite."""
    return fetch_security_events(db=db, limit=limit, severity=severity)
