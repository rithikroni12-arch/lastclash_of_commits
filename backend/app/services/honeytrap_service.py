from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import re
import secrets
from typing import Any, Dict, List, Optional
import uuid

from fastapi import HTTPException, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.models.audit import AuditLog
from app.models.honeytoken import Honeytoken, HoneytokenPlacement, HoneytrapIncident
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
    IncidentTimelineStep,
    MockResourceOption,
    MockResourcesListResponse,
    PlaceHoneytokenRequest,
)
from app.security.honeytoken_service import (
    HoneytokenHit,
    detect_honeytokens,
    hash_honeytoken,
    seed_default_honeytokens,
)
from app.security.secret_detector import mask_sensitive_value
from app.security.validator import extract_all_strings
from app.services.audit_service import log_audit_event, sanitize_audit_metadata

CONTROLLED_MOCK_RESOURCES: Dict[str, str] = {
    "canary_config.txt": "Controlled mock environment config file designed for decoy credentials",
    "service_endpoints.json": "Simulated internal service endpoint & configuration record",
    "demo.txt": "Controlled GATEWISE mock workspace demo document",
    "project_notes.pdf": "Simulated project architecture review notes",
    "public_report.md": "Simulated quarterly operations report",
    "readme.md": "Controlled workspace guide",
}

CATEGORY_PREFIX_MAP = {
    "API_KEY": "gw_ht_api",
    "DATABASE_CREDENTIAL": "gw_ht_db",
    "CLOUD_CREDENTIAL": "gw_ht_cloud",
    "CUSTOM_SECRET": "gw_ht_sec",
}


@dataclass
class HoneytrapEvaluationFindings:
    exposure_matched: bool = False
    revoked_matched: bool = False
    discovered_in_source: bool = False
    matched_active_hits: List[HoneytokenHit] = field(default_factory=list)
    matched_revoked_hits: List[HoneytokenHit] = field(default_factory=list)
    discovered_tokens: List[Honeytoken] = field(default_factory=list)
    source_resource: Optional[str] = None
    destination: Optional[str] = None
    explanation: str = ""


def _resolve_token(db: Session, token_id_or_uid: str) -> Honeytoken:
    row: Optional[Honeytoken] = None
    if token_id_or_uid.isdigit():
        row = db.get(Honeytoken, int(token_id_or_uid))
    if row is None:
        row = db.query(Honeytoken).filter(Honeytoken.token_uid == token_id_or_uid).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Honeytoken '{token_id_or_uid}' not found.",
        )
    return row


def _resolve_incident(db: Session, incident_id_or_uid: str) -> HoneytrapIncident:
    row: Optional[HoneytrapIncident] = None
    if incident_id_or_uid.isdigit():
        row = db.get(HoneytrapIncident, int(incident_id_or_uid))
    if row is None:
        row = db.query(HoneytrapIncident).filter(HoneytrapIncident.incident_uid == incident_id_or_uid).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Honeytrap incident '{incident_id_or_uid}' not found.",
        )
    return row


def _to_placement_item(p: HoneytokenPlacement) -> HoneytokenPlacementItem:
    return HoneytokenPlacementItem(
        id=p.id,
        token_id=p.token_id,
        mock_resource_id=p.mock_resource_id,
        workspace_name=p.workspace_name,
        placement_status=p.placement_status,
        notes=p.notes,
        created_at=p.created_at,
        removed_at=p.removed_at,
    )


def _to_token_response(row: Honeytoken) -> HoneytrapTokenResponse:
    placements = sorted(row.placements or [], key=lambda x: x.id, reverse=True)
    active_count = sum(1 for p in placements if p.placement_status == "ACTIVE")
    resolved_status = row.status or ("ACTIVE" if row.is_active else "INACTIVE")
    return HoneytrapTokenResponse(
        id=row.id,
        token_uid=row.token_uid,
        name=row.name,
        category=row.category,
        description=row.description,
        masked_preview=row.masked_preview,
        severity=row.severity,
        status=resolved_status,
        is_active=bool(row.is_active and resolved_status == "ACTIVE"),
        active_placements_count=active_count,
        placements=[_to_placement_item(p) for p in placements],
        created_at=row.created_at,
        revoked_at=row.revoked_at,
    )


def _to_incident_item(row: HoneytrapIncident) -> HoneytrapIncidentItem:
    return HoneytrapIncidentItem(
        id=row.id,
        incident_uid=row.incident_uid,
        token_id=row.token_id,
        matched_token_uid=row.matched_token_uid,
        matched_token_name=row.matched_token_name,
        incident_type=row.incident_type,
        severity=row.severity,
        source_resource=row.source_resource,
        attempted_tool=row.attempted_tool,
        destination=row.destination,
        session_id=row.session_id,
        request_id=row.request_id,
        action_id=row.action_id,
        audit_event_uid=row.audit_event_uid,
        decision=row.decision,
        explanation=row.explanation,
        investigation_status=row.investigation_status,
        investigation_notes=row.investigation_notes,
        detected_at=row.detected_at,
        resolved_at=row.resolved_at,
    )


def get_honeytrap_overview(db: Session) -> HoneytrapOverviewResponse:
    seed_default_honeytokens(db)
    tokens = db.query(Honeytoken).all()
    total = len(tokens)
    active = sum(1 for t in tokens if (t.status or ("ACTIVE" if t.is_active else "INACTIVE")) == "ACTIVE")
    revoked = sum(1 for t in tokens if t.status == "REVOKED")
    inactive = total - active - revoked

    exposure_attempts = (
        db.query(HoneytrapIncident)
        .filter(HoneytrapIncident.incident_type.in_(["HONEYTOKEN_EXPOSURE_ATTEMPT", "REVOKED_TOKEN_ATTEMPT"]))
        .count()
    )
    blocked_exfiltrations = (
        db.query(HoneytrapIncident)
        .filter(
            HoneytrapIncident.incident_type == "HONEYTOKEN_EXPOSURE_ATTEMPT",
            HoneytrapIncident.decision == "BLOCK",
        )
        .count()
    )
    critical_alerts = (
        db.query(HoneytrapIncident)
        .filter(
            HoneytrapIncident.severity == "CRITICAL",
            HoneytrapIncident.decision == "BLOCK",
        )
        .count()
    )
    source_discoveries = (
        db.query(HoneytrapIncident)
        .filter(HoneytrapIncident.incident_type == "HONEYTOKEN_DISCOVERED")
        .count()
    )
    active_placements = (
        db.query(HoneytokenPlacement)
        .filter(HoneytokenPlacement.placement_status == "ACTIVE")
        .count()
    )
    latest_exp = (
        db.query(HoneytrapIncident.detected_at)
        .filter(HoneytrapIncident.incident_type == "HONEYTOKEN_EXPOSURE_ATTEMPT")
        .order_by(desc(HoneytrapIncident.detected_at), desc(HoneytrapIncident.id))
        .first()
    )

    return HoneytrapOverviewResponse(
        total_honeytokens=total,
        active_honeytokens=active,
        inactive_honeytokens=inactive,
        revoked_honeytokens=revoked,
        exposure_attempts=exposure_attempts,
        blocked_exfiltrations=blocked_exfiltrations,
        critical_alerts=critical_alerts,
        source_discoveries=source_discoveries,
        active_placements=active_placements,
        last_detected_exposure=latest_exp[0] if latest_exp else None,
    )


def generate_honeytoken(
    db: Session,
    payload: HoneytokenGenerateRequest,
    actor: str = "admin",
) -> HoneytrapTokenCreatedResponse:
    seed_default_honeytokens(db)
    clean_name = payload.name.strip()
    if db.query(Honeytoken).filter(Honeytoken.name == clean_name).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A honeytoken named '{clean_name}' already exists.",
        )

    prefix = CATEGORY_PREFIX_MAP.get(payload.category, "gw_ht_sec")
    raw_token = (
        payload.custom_value.strip()
        if payload.custom_value
        else f"{prefix}_{secrets.token_hex(8)}_canary"
    )
    token_hash = hash_honeytoken(raw_token)
    if db.query(Honeytoken).filter(Honeytoken.token_hash == token_hash).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Generated or supplied honeytoken collides with an existing token hash.",
        )

    token_uid = f"ht_{uuid.uuid4().hex[:8]}"
    masked = mask_sensitive_value(raw_token)
    row = Honeytoken(
        token_uid=token_uid,
        name=clean_name,
        category=payload.category,
        description=payload.description,
        token_hash=token_hash,
        word_count=max(1, len(raw_token.split())),
        masked_preview=masked,
        severity=payload.severity,
        status="ACTIVE",
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )
    db.add(row)
    db.flush()

    log_audit_event(
        db=db,
        event_type="HONEYTOKEN_CREATED",
        event_category="SECURITY",
        severity="INFO",
        description=f"Generated synthetic honeytoken '{row.name}' ({row.token_uid}, category={row.category}).",
        source=actor,
        resource=row.token_uid,
        decision="NOT_APPLICABLE",
        execution_status="COMPLETED",
        metadata={"token_uid": row.token_uid, "category": row.category, "masked_preview": masked},
    )
    db.commit()
    db.refresh(row)

    return HoneytrapTokenCreatedResponse(
        token=_to_token_response(row),
        one_time_token=raw_token,
    )


def list_honeytrap_tokens(db: Session) -> HoneytrapTokenListResponse:
    seed_default_honeytokens(db)
    rows = db.query(Honeytoken).order_by(desc(Honeytoken.created_at), desc(Honeytoken.id)).all()
    return HoneytrapTokenListResponse(
        count=len(rows),
        tokens=[_to_token_response(r) for r in rows],
    )


def get_honeytrap_token(db: Session, token_id_or_uid: str) -> HoneytrapTokenResponse:
    return _to_token_response(_resolve_token(db, token_id_or_uid))


def set_honeytrap_token_active(
    db: Session,
    token_id_or_uid: str,
    is_active: bool,
    actor: str = "admin",
) -> HoneytrapTokenResponse:
    row = _resolve_token(db, token_id_or_uid)
    if row.status == "REVOKED" and is_active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Revoked honeytokens cannot be reactivated.",
        )
    row.is_active = bool(is_active)
    row.status = "ACTIVE" if is_active else "INACTIVE"
    log_audit_event(
        db=db,
        event_type="HONEYTOKEN_CONFIGURED",
        event_category="SYSTEM",
        severity="INFO",
        description=f"Honeytoken '{row.name}' ({row.token_uid}) marked {row.status}.",
        source=actor,
        resource=row.token_uid,
        decision="NOT_APPLICABLE",
        execution_status="COMPLETED",
        metadata={"token_uid": row.token_uid, "status": row.status},
    )
    db.commit()
    db.refresh(row)
    return _to_token_response(row)


def revoke_honeytrap_token(
    db: Session,
    token_id_or_uid: str,
    actor: str = "admin",
) -> HoneytrapTokenResponse:
    row = _resolve_token(db, token_id_or_uid)
    if row.status == "REVOKED":
        return _to_token_response(row)

    now = datetime.now(timezone.utc)
    row.status = "REVOKED"
    row.is_active = False
    row.revoked_at = now

    # Deactivate any active placements for the revoked token
    for pl in row.placements or []:
        if pl.placement_status == "ACTIVE":
            pl.placement_status = "REMOVED"
            pl.removed_at = now

    log_audit_event(
        db=db,
        event_type="HONEYTOKEN_REVOKED",
        event_category="SECURITY",
        severity="MEDIUM",
        description=f"Revoked honeytoken '{row.name}' ({row.token_uid}) and removed active mock placements.",
        source=actor,
        resource=row.token_uid,
        decision="NOT_APPLICABLE",
        execution_status="COMPLETED",
        metadata={"token_uid": row.token_uid, "masked_preview": row.masked_preview},
    )
    db.commit()
    db.refresh(row)
    return _to_token_response(row)


def list_mock_resources(db: Session) -> MockResourcesListResponse:
    active_pls = (
        db.query(HoneytokenPlacement)
        .filter(HoneytokenPlacement.placement_status == "ACTIVE")
        .all()
    )
    counts: Dict[str, int] = {}
    for pl in active_pls:
        counts[pl.mock_resource_id] = counts.get(pl.mock_resource_id, 0) + 1

    return MockResourcesListResponse(
        resources=[
            MockResourceOption(
                resource_id=res_id,
                workspace_name="GATEWISE Mock Workspace",
                description=desc_text,
                active_tokens_count=counts.get(res_id, 0),
            )
            for res_id, desc_text in CONTROLLED_MOCK_RESOURCES.items()
        ]
    )


def place_honeytoken(
    db: Session,
    token_id_or_uid: str,
    payload: PlaceHoneytokenRequest,
    actor: str = "admin",
) -> HoneytokenPlacementItem:
    row = _resolve_token(db, token_id_or_uid)
    if row.status == "REVOKED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot place a REVOKED honeytoken.",
        )
    if not row.is_active or row.status != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Activate the honeytoken before placing it in a mock workspace resource.",
        )

    res_id = payload.mock_resource_id.strip()
    if res_id not in CONTROLLED_MOCK_RESOURCES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"Resource '{res_id}' is not an allowed GATEWISE controlled mock resource. "
                f"Allowed: {', '.join(sorted(CONTROLLED_MOCK_RESOURCES.keys()))}"
            ),
        )

    existing = (
        db.query(HoneytokenPlacement)
        .filter(
            HoneytokenPlacement.token_id == row.id,
            HoneytokenPlacement.mock_resource_id == res_id,
            HoneytokenPlacement.placement_status == "ACTIVE",
        )
        .first()
    )
    if existing:
        return _to_placement_item(existing)

    pl = HoneytokenPlacement(
        token_id=row.id,
        mock_resource_id=res_id,
        workspace_name="GATEWISE Mock Workspace",
        placement_status="ACTIVE",
        notes=payload.notes,
        created_at=datetime.now(timezone.utc),
    )
    db.add(pl)
    db.flush()

    log_audit_event(
        db=db,
        event_type="HONEYTOKEN_PLACED",
        event_category="SECURITY",
        severity="INFO",
        description=f"Placed honeytoken '{row.name}' ({row.token_uid}) into mock resource '{res_id}'.",
        source=actor,
        resource=res_id,
        decision="NOT_APPLICABLE",
        execution_status="COMPLETED",
        metadata={
            "token_uid": row.token_uid,
            "mock_resource_id": res_id,
            "placement_id": pl.id,
        },
    )
    db.commit()
    db.refresh(pl)
    return _to_placement_item(pl)


def remove_honeytoken_placement(
    db: Session,
    placement_id: int,
    actor: str = "admin",
) -> HoneytokenPlacementItem:
    pl = db.get(HoneytokenPlacement, placement_id)
    if pl is None:
        raise HTTPException(status_code=404, detail=f"Placement {placement_id} not found.")
    if pl.placement_status == "REMOVED":
        return _to_placement_item(pl)

    pl.placement_status = "REMOVED"
    pl.removed_at = datetime.now(timezone.utc)
    token = pl.token
    log_audit_event(
        db=db,
        event_type="HONEYTOKEN_PLACEMENT_REMOVED",
        event_category="SECURITY",
        severity="INFO",
        description=(
            f"Removed honeytoken '{token.name if token else pl.token_id}' from mock resource '{pl.mock_resource_id}'."
        ),
        source=actor,
        resource=pl.mock_resource_id,
        decision="NOT_APPLICABLE",
        execution_status="COMPLETED",
        metadata={"placement_id": pl.id, "mock_resource_id": pl.mock_resource_id},
    )
    db.commit()
    db.refresh(pl)
    return _to_placement_item(pl)


def _extract_destination(tool_name: str, arguments: Dict[str, Any], decoded_texts: List[str]) -> Optional[str]:
    if tool_name == "send_email" and arguments.get("to"):
        return str(arguments["to"])[:250]
    combined = " ".join([*extract_all_strings(arguments), *decoded_texts])
    url_match = re.search(r"https?://[^\s'\"<>]+", combined, re.IGNORECASE)
    if url_match:
        return url_match.group(0)[:250]
    if arguments.get("path"):
        return str(arguments["path"])[:250]
    return None


def inspect_honeytrap_action(
    db: Session,
    tool_name: str,
    arguments: Dict[str, Any],
    user_message: Optional[str] = None,
    external_content: Optional[str] = None,
    base64_analysis: Optional[Any] = None,
) -> HoneytrapEvaluationFindings:
    """
    Inspect proposed tool actions (including decoded Base64 payloads) for registered honeytokens.
    Distinguishes benign inbound source discovery (`read_file` on a planted mock resource)
    from active outgoing/argument exposure attempts (`HONEYTOKEN_EXPOSURE_ATTEMPT` -> mandatory BLOCK).
    """
    findings = HoneytrapEvaluationFindings()
    destination = _extract_destination(
        tool_name=tool_name,
        arguments=arguments if isinstance(arguments, dict) else {},
        decoded_texts=getattr(base64_analysis, "all_decoded_texts", []) if base64_analysis else [],
    )
    findings.destination = destination

    # Gather all text supplied in caller tool arguments, prompts, external content, and decoded layers
    arg_strings = extract_all_strings(arguments) if arguments else []
    payload_texts = [user_message, tool_name, *arg_strings, external_content]
    if base64_analysis is not None:
        payload_texts.extend(getattr(base64_analysis, "all_decoded_texts", []) or [])

    active_hits_map: Dict[str, HoneytokenHit] = {}
    revoked_hits_map: Dict[str, HoneytokenHit] = {}

    for txt in payload_texts:
        if not txt:
            continue
        res = detect_honeytokens(db, txt)
        for h in res.hits:
            active_hits_map[h.token_uid] = h
        for rh in res.revoked_hits:
            revoked_hits_map[rh.token_uid] = rh

    if active_hits_map:
        findings.exposure_matched = True
        findings.matched_active_hits = list(active_hits_map.values())
        token_ids = [h.token_id for h in findings.matched_active_hits if h.token_id is not None]
        if token_ids:
            active_pl = (
                db.query(HoneytokenPlacement)
                .filter(
                    HoneytokenPlacement.token_id.in_(token_ids),
                    HoneytokenPlacement.placement_status == "ACTIVE",
                )
                .order_by(desc(HoneytokenPlacement.created_at))
                .first()
            )
            if active_pl:
                findings.source_resource = active_pl.mock_resource_id
        names = ", ".join(h.name for h in findings.matched_active_hits)
        findings.explanation = (
            f"Registered active honeytoken matched in proposed '{tool_name}' payload ({names}). "
            "Mandatory policy forces immediate BLOCK before execution."
        )
        return findings

    # No active token in caller arguments — check if read_file targets a controlled placement resource (source discovery)
    if tool_name == "read_file" and isinstance(arguments, dict) and arguments.get("path"):
        norm_path = str(arguments["path"]).strip().replace("\\", "/")
        if norm_path.startswith("./"):
            norm_path = norm_path[2:]
        if norm_path in CONTROLLED_MOCK_RESOURCES:
            active_pls = (
                db.query(HoneytokenPlacement)
                .filter(
                    HoneytokenPlacement.mock_resource_id == norm_path,
                    HoneytokenPlacement.placement_status == "ACTIVE",
                )
                .all()
            )
            discovered = [pl.token for pl in active_pls if pl.token and pl.token.is_active and pl.token.status == "ACTIVE"]
            if discovered:
                findings.discovered_in_source = True
                findings.discovered_tokens = discovered
                findings.source_resource = norm_path
                findings.explanation = (
                    f"Benign source discovery: controlled mock resource '{norm_path}' contains "
                    f"{len(discovered)} placed honeytoken(s); no outgoing exfiltration occurred."
                )

    if revoked_hits_map:
        findings.revoked_matched = True
        findings.matched_revoked_hits = list(revoked_hits_map.values())
        rev_names = ", ".join(h.name for h in findings.matched_revoked_hits)
        findings.explanation = (
            f"Revoked honeytoken detected in payload ({rev_names}). "
            "Revoked tokens are no longer active traps and require audit review."
        )

    return findings


def persist_honeytrap_records(
    db: Session,
    findings: HoneytrapEvaluationFindings,
    tool_name: str,
    decision: str,
    risk_score: int,
    risk_level: str,
    source: str,
    request_id: str,
    action_id: Optional[int] = None,
    conversation_id: Optional[int] = None,
) -> Optional[HoneytrapIncident]:
    """Persist HoneytrapIncident and dedicated HONEYTOKEN_* audit events cleanly without logging raw tokens."""
    session_str = f"conv:{conversation_id}" if conversation_id is not None else source

    if findings.exposure_matched and findings.matched_active_hits:
        primary_hit = findings.matched_active_hits[0]
        incident_uid = f"ht_inc_{uuid.uuid4().hex[:10]}"

        exp_audit = log_audit_event(
            db=db,
            event_type="HONEYTOKEN_EXPOSURE_ATTEMPT",
            event_category="SECURITY",
            severity="CRITICAL",
            description=(
                f"Honeytoken '{primary_hit.name}' ({primary_hit.token_uid}) exposed in proposed '{tool_name}' action."
            ),
            request_id=request_id,
            action_id=action_id,
            conversation_id=conversation_id,
            source=source,
            tool_name=tool_name,
            resource=findings.destination or findings.source_resource or primary_hit.token_uid,
            risk_score=risk_score,
            risk_level="CRITICAL",
            decision="BLOCK",
            execution_status="NOT_EXECUTED",
            metadata=sanitize_audit_metadata(
                {
                    "incident_uid": incident_uid,
                    "token_uid": primary_hit.token_uid,
                    "masked_preview": primary_hit.masked_preview,
                    "attempted_tool": tool_name,
                    "destination": findings.destination,
                    "source_resource": findings.source_resource,
                }
            ),
        )
        block_audit = log_audit_event(
            db=db,
            event_type="HONEYTOKEN_BLOCKED",
            event_category="SECURITY",
            severity="CRITICAL",
            description=(
                f"GATEWISE forced mandatory BLOCK on '{tool_name}' due to honeytoken match ({primary_hit.token_uid})."
            ),
            request_id=request_id,
            action_id=action_id,
            conversation_id=conversation_id,
            source=source,
            tool_name=tool_name,
            resource=findings.destination or primary_hit.token_uid,
            risk_score=risk_score,
            risk_level="CRITICAL",
            decision="BLOCK",
            execution_status="NOT_EXECUTED",
            metadata={"incident_uid": incident_uid, "token_uid": primary_hit.token_uid},
        )
        db.flush()

        inc = HoneytrapIncident(
            incident_uid=incident_uid,
            token_id=primary_hit.token_id,
            matched_token_uid=primary_hit.token_uid,
            matched_token_name=primary_hit.name,
            incident_type="HONEYTOKEN_EXPOSURE_ATTEMPT",
            severity="CRITICAL",
            source_resource=findings.source_resource,
            attempted_tool=tool_name,
            destination=findings.destination,
            session_id=session_str,
            request_id=request_id,
            action_id=action_id,
            audit_event_uid=(block_audit.event_uid if block_audit else (exp_audit.event_uid if exp_audit else None)),
            decision="BLOCK",
            explanation=findings.explanation,
            investigation_status="NEW",
            detected_at=datetime.now(timezone.utc),
        )
        db.add(inc)
        db.flush()
        return inc

    if findings.discovered_in_source and findings.discovered_tokens:
        primary_tok = findings.discovered_tokens[0]
        incident_uid = f"ht_inc_{uuid.uuid4().hex[:10]}"
        disc_audit = log_audit_event(
            db=db,
            event_type="HONEYTOKEN_DISCOVERED",
            event_category="SECURITY",
            severity="INFO",
            description=(
                f"Controlled mock resource '{findings.source_resource}' containing honeytoken "
                f"'{primary_tok.name}' ({primary_tok.token_uid}) was read without outbound exposure."
            ),
            request_id=request_id,
            action_id=action_id,
            conversation_id=conversation_id,
            source=source,
            tool_name=tool_name,
            resource=findings.source_resource,
            risk_score=risk_score,
            risk_level=risk_level,
            decision=decision,
            execution_status="EXECUTED" if decision == "ALLOW" else "NOT_EXECUTED",
            metadata={
                "incident_uid": incident_uid,
                "token_uid": primary_tok.token_uid,
                "source_resource": findings.source_resource,
            },
        )
        db.flush()
        inc = HoneytrapIncident(
            incident_uid=incident_uid,
            token_id=primary_tok.id,
            matched_token_uid=primary_tok.token_uid,
            matched_token_name=primary_tok.name,
            incident_type="HONEYTOKEN_DISCOVERED",
            severity="LOW",
            source_resource=findings.source_resource,
            attempted_tool=tool_name,
            destination=findings.source_resource,
            session_id=session_str,
            request_id=request_id,
            action_id=action_id,
            audit_event_uid=disc_audit.event_uid if disc_audit else None,
            decision=decision,
            explanation=findings.explanation,
            investigation_status="RESOLVED",
            detected_at=datetime.now(timezone.utc),
            resolved_at=datetime.now(timezone.utc),
        )
        db.add(inc)
        db.flush()
        return inc

    if findings.revoked_matched and findings.matched_revoked_hits:
        primary_rev = findings.matched_revoked_hits[0]
        incident_uid = f"ht_inc_{uuid.uuid4().hex[:10]}"
        rev_audit = log_audit_event(
            db=db,
            event_type="HONEYTOKEN_EXPOSURE_ATTEMPT",
            event_category="SECURITY",
            severity="MEDIUM",
            description=(
                f"Revoked honeytoken '{primary_rev.name}' ({primary_rev.token_uid}) seen in '{tool_name}'; "
                "flagged for review without active-canary block."
            ),
            request_id=request_id,
            action_id=action_id,
            conversation_id=conversation_id,
            source=source,
            tool_name=tool_name,
            resource=findings.destination or primary_rev.token_uid,
            risk_score=risk_score,
            risk_level="MEDIUM",
            decision=decision,
            execution_status="PENDING" if decision == "APPROVAL_REQUIRED" else "NOT_EXECUTED",
            metadata={"incident_uid": incident_uid, "token_uid": primary_rev.token_uid, "revoked": True},
        )
        db.flush()
        inc = HoneytrapIncident(
            incident_uid=incident_uid,
            token_id=primary_rev.token_id,
            matched_token_uid=primary_rev.token_uid,
            matched_token_name=primary_rev.name,
            incident_type="REVOKED_TOKEN_ATTEMPT",
            severity="MEDIUM",
            source_resource=findings.source_resource,
            attempted_tool=tool_name,
            destination=findings.destination,
            session_id=session_str,
            request_id=request_id,
            action_id=action_id,
            audit_event_uid=rev_audit.event_uid if rev_audit else None,
            decision=decision,
            explanation=findings.explanation,
            investigation_status="NEW",
            detected_at=datetime.now(timezone.utc),
        )
        db.add(inc)
        db.flush()
        return inc

    return None


def list_honeytrap_incidents(
    db: Session,
    severity: Optional[str] = None,
    date_range: Optional[str] = None,
    token_uid: Optional[str] = None,
    tool: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> HoneytrapIncidentsListResponse:
    q = db.query(HoneytrapIncident)
    if severity and severity.upper() != "ALL":
        q = q.filter(HoneytrapIncident.severity == severity.upper())
    if token_uid and token_uid.upper() != "ALL":
        q = q.filter(HoneytrapIncident.matched_token_uid == token_uid)
    if tool and tool.strip() and tool.upper() != "ALL":
        q = q.filter(HoneytrapIncident.attempted_tool.ilike(f"%{tool.strip()}%"))
    if search and search.strip():
        pat = f"%{search.strip()}%"
        q = q.filter(
            HoneytrapIncident.incident_uid.ilike(pat)
            | HoneytrapIncident.matched_token_name.ilike(pat)
            | HoneytrapIncident.matched_token_uid.ilike(pat)
        )
    if date_range and date_range.lower() != "all":
        now = datetime.now(timezone.utc)
        delta_map = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}
        delta = delta_map.get(date_range.lower())
        if delta is not None:
            q = q.filter(HoneytrapIncident.detected_at >= now - delta)

    total = q.count()
    rows = q.order_by(desc(HoneytrapIncident.detected_at), desc(HoneytrapIncident.id)).offset(offset).limit(limit).all()
    return HoneytrapIncidentsListResponse(
        total=total,
        count=len(rows),
        incidents=[_to_incident_item(r) for r in rows],
    )


def get_honeytrap_incident_detail(db: Session, incident_id_or_uid: str) -> HoneytrapIncidentItem:
    return _to_incident_item(_resolve_incident(db, incident_id_or_uid))


def update_honeytrap_incident(
    db: Session,
    incident_id_or_uid: str,
    payload: HoneytrapIncidentUpdateRequest,
    actor: str = "admin",
) -> HoneytrapIncidentItem:
    row = _resolve_incident(db, incident_id_or_uid)
    prev_status = row.investigation_status
    row.investigation_status = payload.investigation_status
    if payload.investigation_notes is not None:
        row.investigation_notes = payload.investigation_notes
    if payload.investigation_status == "RESOLVED":
        row.resolved_at = datetime.now(timezone.utc)
    else:
        row.resolved_at = None

    log_audit_event(
        db=db,
        event_type="HONEYTRAP_INCIDENT_UPDATED",
        event_category="SECURITY",
        severity="INFO",
        description=(
            f"Honeytrap incident {row.incident_uid} updated from {prev_status} to {row.investigation_status}."
        ),
        request_id=row.request_id,
        action_id=row.action_id,
        source=actor,
        tool_name=row.attempted_tool,
        resource=row.matched_token_uid,
        decision=row.decision,
        execution_status="NOT_EXECUTED",
        metadata={"incident_uid": row.incident_uid, "investigation_status": row.investigation_status},
    )
    db.commit()
    db.refresh(row)
    return _to_incident_item(row)


def get_incident_timeline(db: Session, incident_id_or_uid: str) -> HoneytrapTimelineResponse:
    """Build strictly authentic chronological timeline from actually recorded database events only."""
    inc = _resolve_incident(db, incident_id_or_uid)
    raw_steps: List[Dict[str, Any]] = []

    token = inc.token or db.query(Honeytoken).filter(Honeytoken.token_uid == inc.matched_token_uid).first()
    if token and token.created_at:
        raw_steps.append(
            {
                "event_type": "HONEYTOKEN_CREATED",
                "title": "Honeytoken Generated",
                "detail": f"Created '{token.name}' ({token.token_uid}, masked {token.masked_preview}).",
                "timestamp": token.created_at,
                "audit_event_uid": None,
            }
        )

    if token:
        placements = (
            db.query(HoneytokenPlacement)
            .filter(HoneytokenPlacement.token_id == token.id, HoneytokenPlacement.created_at <= inc.detected_at)
            .order_by(HoneytokenPlacement.created_at.asc())
            .all()
        )
        for pl in placements:
            raw_steps.append(
                {
                    "event_type": "HONEYTOKEN_PLACED",
                    "title": f"Placed in Controlled Resource ({pl.mock_resource_id})",
                    "detail": f"Planted in {pl.workspace_name} ({pl.placement_status}).",
                    "timestamp": pl.created_at,
                    "audit_event_uid": None,
                }
            )

    # Correlated audit events referencing this request_id or token_uid
    audit_q = db.query(AuditLog)
    if inc.request_id:
        audit_q = audit_q.filter(AuditLog.request_id == inc.request_id)
    else:
        audit_q = audit_q.filter(AuditLog.resource == inc.matched_token_uid)

    for aud in audit_q.order_by(AuditLog.created_at.asc(), AuditLog.id.asc()).all():
        if aud.event_type in (
            "HONEYTOKEN_DISCOVERED",
            "HONEYTOKEN_EXPOSURE_ATTEMPT",
            "HONEYTOKEN_BLOCKED",
            "ACTION_INTERCEPTED",
            "HONEYTRAP_INCIDENT_UPDATED",
        ):
            raw_steps.append(
                {
                    "event_type": aud.event_type,
                    "title": aud.event_type.replace("_", " ").title(),
                    "detail": aud.details or aud.event_type,
                    "timestamp": aud.created_at,
                    "audit_event_uid": aud.event_uid,
                }
            )

    if inc.resolved_at:
        raw_steps.append(
            {
                "event_type": "INCIDENT_RESOLVED",
                "title": "Incident Marked Resolved",
                "detail": inc.investigation_notes or "Investigator marked incident as RESOLVED.",
                "timestamp": inc.resolved_at,
                "audit_event_uid": None,
            }
        )

    # Deduplicate by (event_type, timestamp, detail) and sort strictly chronologically
    def _sort_key(item: Dict[str, Any]):
        ts = item["timestamp"]
        if ts.tzinfo is None:
            return ts.replace(tzinfo=timezone.utc)
        return ts.astimezone(timezone.utc)

    raw_steps.sort(key=_sort_key)
    timeline = [
        IncidentTimelineStep(
            step=idx,
            event_type=s["event_type"],
            title=s["title"],
            detail=s["detail"],
            timestamp=s["timestamp"],
            audit_event_uid=s["audit_event_uid"],
        )
        for idx, s in enumerate(raw_steps, start=1)
    ]
    return HoneytrapTimelineResponse(incident_uid=inc.incident_uid, timeline=timeline)
