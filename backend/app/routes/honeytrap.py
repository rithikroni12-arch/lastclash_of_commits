from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.honeytrap import (
    HoneytokenGenerateRequest,
    HoneytokenPlacementItem,
    HoneytrapIncidentItem,
    HoneytrapIncidentsListResponse,
    HoneytrapIncidentUpdateRequest,
    HoneytrapOverviewResponse,
    HoneytrapTimelineResponse,
    HoneytrapTokenCreatedResponse,
    HoneytrapTokenListResponse,
    HoneytrapTokenResponse,
    MockResourcesListResponse,
    PlaceHoneytokenRequest,
)
from app.schemas.setting import HoneytokenStatusRequest
from app.services.honeytrap_service import (
    generate_honeytoken,
    get_honeytrap_incident_detail,
    get_honeytrap_overview,
    get_honeytrap_token,
    get_incident_timeline,
    list_honeytrap_incidents,
    list_honeytrap_tokens,
    list_mock_resources,
    place_honeytoken,
    remove_honeytoken_placement,
    revoke_honeytrap_token,
    set_honeytrap_token_active,
    update_honeytrap_incident,
)

router = APIRouter(prefix="/honeytrap", tags=["Honeytrap Security Center"])


@router.get("/overview", response_model=HoneytrapOverviewResponse)
def honeytrap_overview(db: Session = Depends(get_db)):
    """Return live Honeytrap metrics from SQLite."""
    return get_honeytrap_overview(db)


@router.get("/resources", response_model=MockResourcesListResponse)
def honeytrap_mock_resources(db: Session = Depends(get_db)):
    """List controlled GATEWISE mock workspace resources eligible for token placement."""
    return list_mock_resources(db)


@router.post("/tokens", response_model=HoneytrapTokenCreatedResponse)
def create_honeytrap_token(
    payload: HoneytokenGenerateRequest,
    db: Session = Depends(get_db),
):
    """Generate a synthetic non-functional honeytoken returning plaintext once."""
    return generate_honeytoken(db, payload)


@router.get("/tokens", response_model=HoneytrapTokenListResponse)
def list_tokens(db: Session = Depends(get_db)):
    """List generated honeytokens (masked previews and placement status only)."""
    return list_honeytrap_tokens(db)


@router.get("/tokens/{token_id}", response_model=HoneytrapTokenResponse)
def get_token_details(token_id: str, db: Session = Depends(get_db)):
    return get_honeytrap_token(db, token_id)


@router.patch("/tokens/{token_id}/status", response_model=HoneytrapTokenResponse)
def toggle_token(
    token_id: str,
    payload: HoneytokenStatusRequest,
    db: Session = Depends(get_db),
):
    return set_honeytrap_token_active(db, token_id, payload.is_active)


@router.post("/tokens/{token_id}/revoke", response_model=HoneytrapTokenResponse)
def revoke_token(token_id: str, db: Session = Depends(get_db)):
    """Permanently revoke a honeytoken and deactivate its mock placements."""
    return revoke_honeytrap_token(db, token_id)


@router.post("/tokens/{token_id}/place", response_model=HoneytokenPlacementItem)
def place_token_in_mock_resource(
    token_id: str,
    payload: PlaceHoneytokenRequest,
    db: Session = Depends(get_db),
):
    """Place an active honeytoken in a controlled GATEWISE mock resource."""
    return place_honeytoken(db, token_id, payload)


@router.delete("/placements/{placement_id}", response_model=HoneytokenPlacementItem)
def delete_placement(placement_id: int, db: Session = Depends(get_db)):
    return remove_honeytoken_placement(db, placement_id)


@router.get("/incidents", response_model=HoneytrapIncidentsListResponse)
def get_incidents(
    severity: Optional[str] = Query(default=None),
    date_range: Optional[str] = Query(default=None),
    token_uid: Optional[str] = Query(default=None),
    tool: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=160),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    return list_honeytrap_incidents(
        db=db,
        severity=severity,
        date_range=date_range,
        token_uid=token_uid,
        tool=tool,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/incidents/{incident_id}", response_model=HoneytrapIncidentItem)
def get_incident(incident_id: str, db: Session = Depends(get_db)):
    return get_honeytrap_incident_detail(db, incident_id)


@router.patch("/incidents/{incident_id}", response_model=HoneytrapIncidentItem)
def update_incident(
    incident_id: str,
    payload: HoneytrapIncidentUpdateRequest,
    db: Session = Depends(get_db),
):
    return update_honeytrap_incident(db, incident_id, payload)


@router.get("/incidents/{incident_id}/timeline", response_model=HoneytrapTimelineResponse)
def get_timeline(incident_id: str, db: Session = Depends(get_db)):
    return get_incident_timeline(db, incident_id)
