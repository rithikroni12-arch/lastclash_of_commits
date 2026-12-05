from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.incident import (
    AttackChainResponse,
    IncidentDetailResponse,
    IncidentListResponse,
    IncidentOverviewResponse,
    IncidentRebuildResponse,
    IncidentStatusUpdateRequest,
    IncidentTimelineResponse,
)
from app.services.incident_service import (
    get_incident_attack_chain,
    get_incident_detail,
    get_incident_timeline,
    get_incidents_overview,
    list_incidents,
    rebuild_incidents,
    update_incident_status,
)

router = APIRouter(prefix="/incidents", tags=["Attack Chain Reconstruction"])


@router.get("/overview", response_model=IncidentOverviewResponse)
def incidents_overview(db: Session = Depends(get_db)):
    """Return real-time incident summary counters computed from reconstructed SQLite incidents."""
    return get_incidents_overview(db=db, auto_rebuild=True)


@router.post("/rebuild", response_model=IncidentRebuildResponse)
def trigger_incident_rebuild(db: Session = Depends(get_db)):
    """Idempotently reconstruct attack chain incidents strictly from recorded evidence (no execution)."""
    return rebuild_incidents(db=db)


@router.get("", response_model=IncidentListResponse)
def get_incidents(
    severity: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    source_type: Optional[str] = Query(default=None),
    date_range: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=200),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    """List paginated reconstructed security incidents with filters and search."""
    return list_incidents(
        db=db,
        severity=severity,
        status_filter=status,
        source_type=source_type,
        date_range=date_range,
        search=search,
        limit=limit,
        offset=offset,
        auto_rebuild=True,
    )


@router.get("/{incident_id}", response_model=IncidentDetailResponse)
def get_incident_details(
    incident_id: str,
    db: Session = Depends(get_db),
):
    """Retrieve complete evidence-based investigation summary for a reconstructed incident."""
    return get_incident_detail(db=db, incident_id_or_ref=incident_id)


@router.get("/{incident_id}/timeline", response_model=IncidentTimelineResponse)
def get_incident_timeline_events(
    incident_id: str,
    db: Session = Depends(get_db),
):
    """Retrieve chronologically ordered correlated audit events and relationship confidence."""
    return get_incident_timeline(db=db, incident_id_or_ref=incident_id)


@router.get("/{incident_id}/attack-chain", response_model=AttackChainResponse)
def get_incident_chain_graph(
    incident_id: str,
    db: Session = Depends(get_db),
):
    """Return structured Attack Chain nodes and edges reconstructed strictly from recorded evidence."""
    return get_incident_attack_chain(db=db, incident_id_or_ref=incident_id)


@router.patch("/{incident_id}/status", response_model=IncidentDetailResponse)
def patch_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdateRequest,
    db: Session = Depends(get_db),
):
    """Update incident investigation status and analyst notes without overriding security decisions."""
    return update_incident_status(db=db, incident_id_or_ref=incident_id, payload=payload)
