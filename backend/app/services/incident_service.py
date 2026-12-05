from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any, Dict, List, Optional, Set, Tuple

from fastapi import HTTPException, status
from sqlalchemy import desc, or_
from sqlalchemy.orm import Session, joinedload

from app.models.action import ToolAction
from app.models.approval import Approval
from app.models.audit import AuditLog
from app.models.document_scan import DocumentScan
from app.models.email_execution import EmailExecution
from app.models.honeytoken import HoneytrapIncident
from app.models.incident import IncidentEventLink, SecurityIncident
from app.models.security_event import SecurityEvent
from app.schemas.incident import (
    AttackChainEdge,
    AttackChainNode,
    AttackChainResponse,
    IncidentDetailResponse,
    IncidentListResponse,
    IncidentOverviewResponse,
    IncidentRebuildResponse,
    IncidentStatusUpdateRequest,
    IncidentSummaryItem,
    IncidentTimelineEventItem,
    IncidentTimelineResponse,
)
from app.security.validator import redact_sensitive_data
from app.services.audit_service import log_audit_event, sanitize_audit_metadata

SECURITY_SIGNAL_EVENT_TYPES = {
    "PROMPT_INJECTION_DETECTED",
    "HONEYTOKEN_EXPOSURE_ATTEMPT",
    "HONEYTOKEN_BLOCKED",
    "HONEYTOKEN_DISCOVERED",
    "HONEYTOKEN_DETECTED",
    "REVOKED_TOKEN_ATTEMPT",
    "BASE64_MALICIOUS_PAYLOAD",
    "SECRET_EXPOSED_IN_BASE64",
    "BASE64_BINARY_PAYLOAD",
    "BASE64_SIZE_LIMIT_EXCEEDED",
    "BASE64_DEPTH_LIMIT_EXCEEDED",
    "DOCUMENT_SCAN_BLOCKED",
    "SECURITY_DECISION_BLOCKED",
    "SECURITY_DECISION_APPROVAL_REQUIRED",
    "APPROVAL_REQUESTED",
    "APPROVAL_GRANTED",
    "APPROVAL_REJECTED",
    "APPROVAL_EXPIRED",
    "SECURITY_REVALIDATION_FAILED",
    "EMAIL_APPROVAL_REQUIRED",
    "EMAIL_APPROVED",
    "EMAIL_REJECTED",
    "EMAIL_BLOCKED",
    "EMAIL_EXECUTION_FAILED",
    "EMAIL_DELIVERY_UNKNOWN",
    "EMAIL_SENT",
    "MALFORMED_MODEL_RESPONSE",
    "AI_TOOL_PROPOSAL_REJECTED",
    "SIMULATION_ATTACK_DETECTED",
}


class _DisjointSet:
    def __init__(self, items: List[int]) -> None:
        self.parent = {x: x for x in items}

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


def _ensure_utc(dt: Optional[datetime]) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _resolve_incident(db: Session, incident_id_or_ref: str) -> SecurityIncident:
    row: Optional[SecurityIncident] = None
    if incident_id_or_ref.isdigit():
        row = db.get(SecurityIncident, int(incident_id_or_ref))
    if row is None:
        row = (
            db.query(SecurityIncident)
            .filter(SecurityIncident.incident_reference == incident_id_or_ref.strip())
            .first()
        )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id_or_ref}' not found.",
        )
    return row


def _classify_event_stage(ev: AuditLog) -> str:
    et = (ev.event_type or "").upper()
    if et.startswith("DOCUMENT_SCAN") or et == "AI_MESSAGE_RECEIVED":
        return "SOURCE"
    if et.startswith("HONEYTOKEN_") or et == "REVOKED_TOKEN_ATTEMPT":
        return "HONEYTOKEN_EVENT"
    if et.startswith(("PROMPT_INJECTION", "BASE64_", "SECRET_EXPOSED", "RISK_ASSESSMENT", "POLICY_EVALUATION", "SECURITY_REVALIDATION", "SIMULATION_ATTACK")):
        return "DETECTION"
    if et.startswith(("AI_TOOL_", "EMAIL_PROPOSED")) or et == "AI_RESPONSE_GENERATED":
        return "AI_ACTION"
    if et.startswith("APPROVAL_") or et in ("EMAIL_APPROVAL_REQUIRED", "EMAIL_APPROVED", "EMAIL_REJECTED"):
        return "APPROVAL"
    if et.startswith(("TOOL_EXECUTION_", "EXECUTION_", "EMAIL_EXECUTION_", "EMAIL_SENT", "EMAIL_DELIVERY_UNKNOWN")):
        return "EXECUTION"
    if et.startswith(("SECURITY_DECISION_", "EMAIL_BLOCKED")):
        return "FINAL_DECISION"
    if ev.tool_name in ("read_file", "database_query", "search_documents"):
        return "SENSITIVE_DATA_ACCESS"
    return "DETECTION"


def _component_for_event(ev: AuditLog) -> str:
    et = (ev.event_type or "").upper()
    if et.startswith("DOCUMENT_SCAN"):
        return "Document Scanner"
    if et.startswith("BASE64_") or et == "SECRET_EXPOSED_IN_BASE64":
        return "Base64 Engine"
    if et.startswith("HONEYTOKEN_") or et == "REVOKED_TOKEN_ATTEMPT":
        return "Honeytrap Center"
    if et.startswith("EMAIL_"):
        return "Email Execution Guard"
    if et.startswith("APPROVAL_") or et.startswith("SECURITY_REVALIDATION"):
        return "Approval Center"
    if et.startswith("SIMULATION_") or (ev.source or "").startswith("simulator"):
        return "Attack Simulator"
    if et.startswith(("AI_", "MALFORMED_")) or ev.source == "ollama":
        return "AI Assistant"
    return "GATEWISE Security Pipeline"


def _to_summary(row: SecurityIncident) -> IncidentSummaryItem:
    return IncidentSummaryItem(
        id=row.id,
        incident_reference=row.incident_reference,
        title=row.title,
        description=row.description,
        severity=row.severity,
        status=row.status,
        analyst_notes=row.analyst_notes,
        first_seen_at=row.first_seen_at,
        last_seen_at=row.last_seen_at,
        source_type=row.source_type,
        source_reference=row.source_reference,
        primary_session_id=row.primary_session_id,
        primary_request_id=row.primary_request_id,
        event_count=row.event_count,
        final_decision=row.final_decision,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _deterministic_ref(correlation_key: str) -> str:
    digest = hashlib.sha256(correlation_key.encode("utf-8")).hexdigest()[:8].upper()
    return f"INC-{digest}"


def rebuild_incidents(db: Session) -> IncidentRebuildResponse:
    """
    Idempotently reconstruct persisted SecurityIncident & IncidentEventLink records
    purely from recorded database evidence (AuditLog, DocumentScan, ToolAction, Approval,
    HoneytrapIncident, EmailExecution). Never executes tools or mutates decisions.
    """
    all_logs: List[AuditLog] = (
        db.query(AuditLog)
        .filter(AuditLog.event_type != "INCIDENT_STATUS_UPDATED")
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
        .all()
    )
    if not all_logs:
        total_now = db.query(SecurityIncident).count()
        return IncidentRebuildResponse(
            reconstructed_count=0,
            updated_count=0,
            total_incidents=total_now,
            rebuilt_at=datetime.now(timezone.utc),
        )

    logs_by_id: Dict[int, AuditLog] = {r.id: r for r in all_logs}
    logs_by_uid: Dict[str, AuditLog] = {r.event_uid: r for r in all_logs if r.event_uid}

    all_scans = db.query(DocumentScan).order_by(DocumentScan.created_at.asc(), DocumentScan.id.asc()).all()
    scans_by_uid: Dict[str, DocumentScan] = {s.scan_uid: s for s in all_scans}

    all_actions = db.query(ToolAction).all()
    actions_by_id: Dict[int, ToolAction] = {a.id: a for a in all_actions}
    actions_by_req: Dict[str, ToolAction] = {a.request_id: a for a in all_actions if a.request_id}

    all_approvals = db.query(Approval).all()
    approvals_by_id: Dict[int, Approval] = {a.id: a for a in all_approvals}
    approvals_by_action: Dict[int, Approval] = {a.action_id: a for a in all_approvals}

    all_ht_incidents = db.query(HoneytrapIncident).all()
    ht_by_action: Dict[int, List[HoneytrapIncident]] = {}
    ht_by_req: Dict[str, List[HoneytrapIncident]] = {}
    for ht in all_ht_incidents:
        if ht.action_id is not None:
            ht_by_action.setdefault(ht.action_id, []).append(ht)
        if ht.request_id:
            ht_by_req.setdefault(ht.request_id, []).append(ht)

    all_emails = db.query(EmailExecution).all()
    emails_by_action: Dict[int, EmailExecution] = {e.action_id: e for e in all_emails if e.action_id is not None}
    emails_by_app: Dict[int, EmailExecution] = {e.approval_id: e for e in all_emails if e.approval_id is not None}
    emails_by_req: Dict[str, EmailExecution] = {e.request_id: e for e in all_emails if e.request_id}

    sec_events_by_action: Dict[int, SecurityEvent] = {
        se.action_id: se
        for se in db.query(SecurityEvent).filter(SecurityEvent.action_id.isnot(None)).all()
    }

    dsu = _DisjointSet([r.id for r in all_logs])
    link_reasons: Dict[int, Tuple[str, str, str]] = {}

    def _set_link(ev_id: int, rel_type: str, confidence: str, reason: str) -> None:
        existing = link_reasons.get(ev_id)
        if existing is None or (existing[1] == "INFERRED" and confidence == "CONFIRMED"):
            link_reasons[ev_id] = (rel_type, confidence, reason)

    # 1. Exact Request ID, Action ID, and Approval ID correlation
    by_req: Dict[str, List[int]] = {}
    by_action: Dict[int, List[int]] = {}
    by_approval: Dict[int, List[int]] = {}

    for r in all_logs:
        if r.request_id:
            by_req.setdefault(r.request_id, []).append(r.id)
        if r.action_id is not None:
            by_action.setdefault(r.action_id, []).append(r.id)
        if r.approval_id is not None:
            by_approval.setdefault(r.approval_id, []).append(r.id)

    for req_id, ev_ids in by_req.items():
        head = ev_ids[0]
        for eid in ev_ids[1:]:
            dsu.union(head, eid)
            _set_link(eid, "SHARED_REQUEST_ID", "CONFIRMED", f"Correlated via verified request_id '{req_id}'.")

    for act_id, ev_ids in by_action.items():
        head = ev_ids[0]
        for eid in ev_ids[1:]:
            dsu.union(head, eid)
            _set_link(eid, "SHARED_ACTION_ID", "CONFIRMED", f"Correlated via tool_action ID #{act_id}.")

    for app_id, ev_ids in by_approval.items():
        head = ev_ids[0]
        for eid in ev_ids[1:]:
            dsu.union(head, eid)
            _set_link(eid, "APPROVAL_BINDING", "CONFIRMED", f"Linked via approval request ID #{app_id}.")

    # Link DocumentScan audit_event_uid explicitly with scan_uid request_id events
    for scan in all_scans:
        scan_ev_ids = list(by_req.get(scan.scan_uid, []))
        if scan.audit_event_uid and scan.audit_event_uid in logs_by_uid:
            scan_ev_id = logs_by_uid[scan.audit_event_uid].id
            if scan_ev_id not in scan_ev_ids:
                scan_ev_ids.insert(0, scan_ev_id)
        if len(scan_ev_ids) > 1:
            head = scan_ev_ids[0]
            for eid in scan_ev_ids[1:]:
                dsu.union(head, eid)
                _set_link(eid, "DOCUMENT_SCAN_CORRELATION", "CONFIRMED", f"Belongs to document scan '{scan.scan_uid}'.")

    # 2. Explicit & Inferred Document Provenance Linking
    # Explicit: audit metadata or security event carries source_scan_uid == scan.scan_uid -> CONFIRMED
    # Inferred: flagged DocumentScan filename or scan_uid appears in subsequent security action arguments/message -> INFERRED
    for r in all_logs:
        meta = r.metadata_json if isinstance(r.metadata_json, dict) else {}
        explicit_scan_uid = meta.get("source_scan_uid")
        if not explicit_scan_uid and r.action_id in sec_events_by_action:
            dc = sec_events_by_action[r.action_id].detected_content or {}
            if isinstance(dc, dict):
                explicit_scan_uid = dc.get("source_scan_uid")

        if explicit_scan_uid and explicit_scan_uid in scans_by_uid:
            scan = scans_by_uid[explicit_scan_uid]
            scan_ev_ids = by_req.get(scan.scan_uid, [])
            if not scan_ev_ids and scan.audit_event_uid and scan.audit_event_uid in logs_by_uid:
                scan_ev_ids = [logs_by_uid[scan.audit_event_uid].id]
            if scan_ev_ids:
                dsu.union(scan_ev_ids[0], r.id)
                _set_link(
                    r.id,
                    "DOCUMENT_PROVENANCE_LINK",
                    "CONFIRMED",
                    f"Confirmed provenance from uploaded document '{scan.original_filename}' ({scan.scan_uid}).",
                )

    # Inferred provenance ONLY when a flagged scan's filename (>=5 chars) or scan_uid appears inside a subsequent action payload
    flagged_scans = [
        s for s in all_scans if s.findings_count > 0 or s.decision in ("BLOCK", "APPROVAL_REQUIRED")
    ]
    for r in all_logs:
        if r.action_id is None or r.action_id not in actions_by_id:
            continue
        act = actions_by_id[r.action_id]
        haystack = " ".join(
            [
                str(act.resource or ""),
                str(act.arguments_json or ""),
                str(r.details or ""),
            ]
        ).lower()
        r_ts = _ensure_utc(r.created_at)
        for scan in flagged_scans:
            if _ensure_utc(scan.created_at) > r_ts:
                continue
            scan_ev_ids = by_req.get(scan.scan_uid, [])
            if not scan_ev_ids and scan.audit_event_uid and scan.audit_event_uid in logs_by_uid:
                scan_ev_ids = [logs_by_uid[scan.audit_event_uid].id]
            if not scan_ev_ids:
                continue
            fname = (scan.original_filename or "").strip().lower()
            matched_uid = scan.scan_uid.lower() in haystack
            matched_fname = len(fname) >= 5 and fname in haystack
            if matched_uid or matched_fname:
                if dsu.find(scan_ev_ids[0]) != dsu.find(r.id):
                    dsu.union(scan_ev_ids[0], r.id)
                    _set_link(
                        r.id,
                        "INFERRED_DOCUMENT_REFERENCE",
                        "INFERRED",
                        f"Inferred relationship: subsequent tool action references flagged document '{scan.original_filename}' ({scan.scan_uid}).",
                    )

    # 3. Same-conversation multi-step security chains (only link security-relevant actions within same conversation_id)
    conv_security_events: Dict[int, List[int]] = {}
    for r in all_logs:
        if r.conversation_id is None:
            continue
        is_sec = (
            r.decision in ("BLOCK", "APPROVAL_REQUIRED")
            or (r.event_type or "").upper() in SECURITY_SIGNAL_EVENT_TYPES
            or (r.action_id is not None and r.action_id in ht_by_action)
        )
        if is_sec:
            conv_security_events.setdefault(r.conversation_id, []).append(r.id)

    for conv_id, ev_ids in conv_security_events.items():
        if len(ev_ids) >= 2:
            head = ev_ids[0]
            for eid in ev_ids[1:]:
                if dsu.find(head) != dsu.find(eid):
                    dsu.union(head, eid)
                    _set_link(
                        eid,
                        "CONVERSATION_SESSION_LINK",
                        "CONFIRMED",
                        f"Part of multi-step security activity in AI conversation conv:{conv_id}.",
                    )

    # Pull non-security context events (like AI_MESSAGE_RECEIVED) only when they already share request_id
    # (Done cleanly in Step 1 via SHARED_REQUEST_ID without cross-polluting unrelated turns!)

    # Group logs by DSU root
    clusters: Dict[int, List[AuditLog]] = {}
    for r in all_logs:
        root = dsu.find(r.id)
        clusters.setdefault(root, []).append(r)

    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    reconstructed_count = 0
    updated_count = 0

    existing_incidents = {
        inc.correlation_key: inc
        for inc in db.query(SecurityIncident).options(joinedload(SecurityIncident.event_links)).all()
    }
    # Also map existing event ownership to avoid creating duplicate incident if root key shifts when new linked event arrives
    existing_by_event_id: Dict[int, SecurityIncident] = {}
    for inc in existing_incidents.values():
        for lnk in inc.event_links:
            existing_by_event_id[lnk.audit_event_id] = inc

    seen_incident_ids: Set[int] = set()

    for _root_id, evs in clusters.items():
        evs.sort(key=lambda x: (_ensure_utc(x.created_at), x.id))

        # Check security-relevance gate so benign standalone info logs don't pollute Incidents
        cluster_scans: List[DocumentScan] = []
        seen_scan_uids: Set[str] = set()
        cluster_actions: List[ToolAction] = []
        seen_action_ids: Set[int] = set()
        cluster_approvals: List[Approval] = []
        seen_app_ids: Set[int] = set()
        cluster_ht: List[HoneytrapIncident] = []
        seen_ht_uids: Set[str] = set()
        cluster_emails: List[EmailExecution] = []
        seen_em_uids: Set[str] = set()

        has_security_signal = False
        has_base64 = False

        for ev in evs:
            et = (ev.event_type or "").upper()
            if (
                ev.decision in ("BLOCK", "APPROVAL_REQUIRED")
                or et in SECURITY_SIGNAL_EVENT_TYPES
            ):
                has_security_signal = True
            if et.startswith("BASE64_") or et == "SECRET_EXPOSED_IN_BASE64":
                has_base64 = True

            if ev.request_id and ev.request_id in scans_by_uid and ev.request_id not in seen_scan_uids:
                seen_scan_uids.add(ev.request_id)
                sc = scans_by_uid[ev.request_id]
                cluster_scans.append(sc)
                if sc.findings_count > 0 or sc.decision in ("BLOCK", "APPROVAL_REQUIRED") or sc.ocr_required:
                    has_security_signal = True

            if ev.action_id is not None and ev.action_id in actions_by_id and ev.action_id not in seen_action_ids:
                seen_action_ids.add(ev.action_id)
                act = actions_by_id[ev.action_id]
                cluster_actions.append(act)
                if act.decision in ("BLOCK", "APPROVAL_REQUIRED"):
                    has_security_signal = True
            elif ev.request_id and ev.request_id in actions_by_req:
                act = actions_by_req[ev.request_id]
                if act.id not in seen_action_ids:
                    seen_action_ids.add(act.id)
                    cluster_actions.append(act)
                    if act.decision in ("BLOCK", "APPROVAL_REQUIRED"):
                        has_security_signal = True

            if ev.approval_id is not None and ev.approval_id in approvals_by_id and ev.approval_id not in seen_app_ids:
                seen_app_ids.add(ev.approval_id)
                cluster_approvals.append(approvals_by_id[ev.approval_id])
                has_security_signal = True

            for act_id_ref in list(seen_action_ids):
                if act_id_ref in approvals_by_action:
                    ap = approvals_by_action[act_id_ref]
                    if ap.id not in seen_app_ids:
                        seen_app_ids.add(ap.id)
                        cluster_approvals.append(ap)
                        has_security_signal = True

            if ev.action_id is not None:
                for ht in ht_by_action.get(ev.action_id, []):
                    if ht.incident_uid not in seen_ht_uids:
                        seen_ht_uids.add(ht.incident_uid)
                        cluster_ht.append(ht)
                        has_security_signal = True
            if ev.request_id:
                for ht in ht_by_req.get(ev.request_id, []):
                    if ht.incident_uid not in seen_ht_uids:
                        seen_ht_uids.add(ht.incident_uid)
                        cluster_ht.append(ht)
                        has_security_signal = True

            em = None
            if ev.approval_id is not None and ev.approval_id in emails_by_app:
                em = emails_by_app[ev.approval_id]
            elif ev.action_id is not None and ev.action_id in emails_by_action:
                em = emails_by_action[ev.action_id]
            elif ev.request_id and ev.request_id in emails_by_req:
                em = emails_by_req[ev.request_id]
            if em is not None and em.execution_uid not in seen_em_uids:
                seen_em_uids.add(em.execution_uid)
                cluster_emails.append(em)
                has_security_signal = True

        if not has_security_signal:
            continue

        # Determine stable correlation_key & human-readable incident summary
        conv_ids = [e.conversation_id for e in evs if e.conversation_id is not None]
        primary_conv_id = conv_ids[0] if conv_ids else None
        req_ids = [e.request_id for e in evs if e.request_id]
        primary_req_id = req_ids[-1] if req_ids else None
        if cluster_scans:
            corr_key = f"chain:scan:{cluster_scans[0].scan_uid}"
        elif primary_conv_id is not None and len(conv_security_events.get(primary_conv_id, [])) >= 2:
            corr_key = f"chain:conv:{primary_conv_id}"
        elif primary_req_id:
            corr_key = f"chain:req:{primary_req_id}"
        elif cluster_actions:
            corr_key = f"chain:act:{cluster_actions[0].id}"
        else:
            corr_key = f"chain:evt:{evs[0].id}"

        # Reuse existing incident if correlation_key matches OR any audit event was already linked
        inc_row = existing_incidents.get(corr_key)
        if inc_row is None:
            for ev in evs:
                if ev.id in existing_by_event_id and existing_by_event_id[ev.id].id not in seen_incident_ids:
                    inc_row = existing_by_event_id[ev.id]
                    break

        # Severity (strictly derived from real event / honeytrap / risk scores)
        if any(ht.incident_type == "HONEYTOKEN_EXPOSURE_ATTEMPT" for ht in cluster_ht) or any(
            (e.severity or "").upper() == "CRITICAL" for e in evs
        ):
            calc_severity = "CRITICAL"
        elif any((e.severity or "").upper() == "HIGH" for e in evs) or any(
            e.event_type in ("PROMPT_INJECTION_DETECTED", "DOCUMENT_SCAN_BLOCKED", "SECRET_EXPOSED_IN_BASE64")
            for e in evs
        ):
            calc_severity = "HIGH"
        elif any(e.decision in ("APPROVAL_REQUIRED", "BLOCK") for e in evs) or any(
            (e.severity or "").upper() == "MEDIUM" for e in evs
        ):
            calc_severity = "MEDIUM"
        else:
            calc_severity = "LOW"

        # Final Decision
        if any(a.decision == "BLOCK" for a in cluster_actions) or any(
            e.event_type in ("HONEYTOKEN_BLOCKED", "EMAIL_BLOCKED", "DOCUMENT_SCAN_BLOCKED") for e in evs
        ) or (not cluster_approvals and not cluster_emails and any(e.decision == "BLOCK" for e in evs)):
            final_decision = "BLOCK"
        elif any(em.execution_status == "SENT" for em in cluster_emails):
            final_decision = "SENT"
        elif any(em.execution_status == "DELIVERY_UNKNOWN" for em in cluster_emails):
            final_decision = "DELIVERY_UNKNOWN"
        elif any(em.execution_status == "FAILED" for em in cluster_emails):
            final_decision = "FAILED"
        elif any(ap.status == "REJECTED" for ap in cluster_approvals):
            final_decision = "REJECTED"
        elif any(ap.status == "EXECUTED" for ap in cluster_approvals):
            final_decision = "ALLOW"
        elif any(ap.status == "PENDING" for ap in cluster_approvals) or any(
            e.decision == "APPROVAL_REQUIRED" for e in evs
        ):
            final_decision = "APPROVAL_REQUIRED"
        else:
            final_decision = evs[-1].decision or "NOT_APPLICABLE"

        # Source Type & Reference & Title
        if cluster_scans:
            src_type = "DOCUMENT_UPLOAD"
            src_ref = f"{cluster_scans[0].original_filename} ({cluster_scans[0].scan_uid})"
        elif any(ht.incident_type == "HONEYTOKEN_EXPOSURE_ATTEMPT" for ht in cluster_ht):
            src_type = "HONEYTRAP"
            src_ref = cluster_ht[0].matched_token_name
        elif has_base64:
            src_type = "BASE64_PAYLOAD"
            src_ref = primary_req_id or evs[0].event_uid
        elif cluster_emails:
            src_type = "EMAIL_ACTION"
            src_ref = cluster_emails[0].original_recipient
        elif any((e.source or "").startswith("simulator") for e in evs):
            src_type = "SIMULATOR"
            src_ref = primary_req_id or evs[0].event_uid
        elif primary_conv_id is not None or any(e.source == "ollama" for e in evs):
            src_type = "AI_ASSISTANT"
            src_ref = f"conv:{primary_conv_id}" if primary_conv_id is not None else (primary_req_id or evs[0].event_uid)
        else:
            src_type = "SECURITY_PIPELINE"
            src_ref = primary_req_id or evs[0].event_uid

        # Descriptive SOC title
        if cluster_scans and cluster_emails:
            title = f"Malicious Document '{cluster_scans[0].original_filename}' Linked to Outbound Email ({final_decision})"
        elif cluster_scans and cluster_actions:
            title = f"Document Scan '{cluster_scans[0].original_filename}' Escalated to AI Tool '{cluster_actions[-1].tool_name}'"
        elif cluster_scans:
            title = f"Suspicious Document Upload Blocked/Flagged: {cluster_scans[0].original_filename}"
        elif any(ht.incident_type == "HONEYTOKEN_EXPOSURE_ATTEMPT" for ht in cluster_ht):
            title = f"Honeytoken Exposure Blocked ({cluster_ht[0].matched_token_name} via {cluster_ht[0].attempted_tool})"
        elif any(ht.incident_type == "REVOKED_TOKEN_ATTEMPT" for ht in cluster_ht):
            title = f"Revoked Honeytoken Reuse Escalated ({cluster_ht[0].matched_token_name})"
        elif any(ht.incident_type == "HONEYTOKEN_DISCOVERED" for ht in cluster_ht):
            title = f"Honeytoken Source Discovery in Mock Workspace ({cluster_ht[0].source_resource})"
        elif has_base64 and final_decision == "BLOCK":
            title = f"Obfuscated Base64 Threat Blocked ({cluster_actions[-1].tool_name if cluster_actions else 'AI Input'})"
        elif cluster_emails:
            target_em = cluster_emails[-1]
            title = f"Email Action to '{target_em.original_recipient}' ({final_decision})"
        elif len(cluster_actions) >= 2:
            title = f"Repeated Suspicious AI Tool Chain ({len(cluster_actions)} actions in conv:{primary_conv_id})"
        elif cluster_actions:
            title = f"Security Enforcement on '{cluster_actions[-1].tool_name}' ({final_decision})"
        else:
            title = f"Security Detection Chain ({evs[-1].event_type})"

        desc_parts = [e.details for e in evs if e.details and e.event_type in SECURITY_SIGNAL_EVENT_TYPES]
        description_text = "; ".join(dict.fromkeys(desc_parts))[:900] if desc_parts else (evs[-1].details or title)

        # Incomplete chain notes (evidence-only, no fabricated steps)
        incomplete_notes: List[str] = []
        if (cluster_emails or cluster_actions) and not cluster_scans and primary_conv_id is None:
            incomplete_notes.append(
                "Originating AI conversation session ID or uploaded document provenance was not recorded for this direct/API tool action."
            )
        if cluster_scans and not cluster_actions:
            incomplete_notes.append(
                "No downstream AI Assistant or tool call is linked to this document scan."
            )

        summary_payload = sanitize_audit_metadata(
            {
                "scan_uids": [s.scan_uid for s in cluster_scans],
                "action_ids": [a.id for a in cluster_actions],
                "approval_ids": [a.id for a in cluster_approvals],
                "honeytrap_incident_uids": [h.incident_uid for h in cluster_ht],
                "email_execution_uids": [e.execution_uid for e in cluster_emails],
                "base64_detected": has_base64,
                "incomplete_chain_notes": incomplete_notes,
            }
        )

        primary_sess = f"conv:{primary_conv_id}" if primary_conv_id is not None else (primary_req_id or f"evt:{evs[0].id}")
        first_ts = _ensure_utc(evs[0].created_at)
        last_ts = _ensure_utc(evs[-1].created_at)

        if inc_row is None:
            inc_row = SecurityIncident(
                incident_reference=_deterministic_ref(corr_key),
                correlation_key=corr_key,
                title=title[:220],
                description=description_text,
                severity=calc_severity,
                status="CONTAINED" if final_decision == "BLOCK" else "OPEN",
                first_seen_at=first_ts,
                last_seen_at=last_ts,
                source_type=src_type,
                source_reference=(src_ref or "")[:255] or None,
                primary_session_id=primary_sess[:64],
                primary_request_id=(primary_req_id or "")[:64] or None,
                event_count=len(evs),
                final_decision=final_decision,
                evidence_summary_json=summary_payload if isinstance(summary_payload, dict) else {},
            )
            db.add(inc_row)
            db.flush()
            existing_incidents[corr_key] = inc_row
            reconstructed_count += 1
        else:
            inc_row.title = title[:220]
            inc_row.description = description_text
            inc_row.severity = calc_severity
            inc_row.first_seen_at = first_ts
            inc_row.last_seen_at = last_ts
            inc_row.source_type = src_type
            inc_row.source_reference = (src_ref or "")[:255] or None
            inc_row.primary_session_id = primary_sess[:64]
            inc_row.primary_request_id = (primary_req_id or "")[:64] or None
            inc_row.event_count = len(evs)
            inc_row.final_decision = final_decision
            inc_row.evidence_summary_json = summary_payload if isinstance(summary_payload, dict) else {}
            updated_count += 1

        seen_incident_ids.add(inc_row.id)

        # Idempotent IncidentEventLink sync (never duplicates due to existing map & uq_incident_audit_event)
        existing_links_by_ev_id = {lnk.audit_event_id: lnk for lnk in (inc_row.event_links or [])}
        for seq_idx, ev in enumerate(evs, start=1):
            rel_type, conf, reason = link_reasons.get(
                ev.id,
                (
                    "PRIMARY_INCIDENT_ANCHOR",
                    "CONFIRMED",
                    f"Initial correlated evidence event ({ev.event_type}).",
                ),
            )
            stage = _classify_event_stage(ev)
            if ev.id in existing_links_by_ev_id:
                lnk = existing_links_by_ev_id[ev.id]
                lnk.sequence_number = seq_idx
                lnk.stage_type = stage
                lnk.relationship_type = rel_type
                lnk.relationship_confidence = conf
                lnk.relationship_reason = reason
            else:
                db.add(
                    IncidentEventLink(
                        incident_id=inc_row.id,
                        audit_event_id=ev.id,
                        sequence_number=seq_idx,
                        stage_type=stage,
                        relationship_type=rel_type,
                        relationship_confidence=conf,
                        relationship_reason=reason,
                    )
                )

    db.commit()
    total_incidents = db.query(SecurityIncident).count()
    return IncidentRebuildResponse(
        reconstructed_count=reconstructed_count,
        updated_count=updated_count,
        total_incidents=total_incidents,
        rebuilt_at=datetime.now(timezone.utc),
    )


def get_incidents_overview(db: Session, auto_rebuild: bool = True) -> IncidentOverviewResponse:
    if auto_rebuild:
        rebuild_incidents(db)
    rows = db.query(SecurityIncident).order_by(desc(SecurityIncident.last_seen_at)).all()
    return IncidentOverviewResponse(
        total_incidents=len(rows),
        critical_incidents=sum(1 for r in rows if r.severity == "CRITICAL"),
        high_risk_incidents=sum(1 for r in rows if r.severity == "HIGH"),
        medium_risk_incidents=sum(1 for r in rows if r.severity == "MEDIUM"),
        low_risk_incidents=sum(1 for r in rows if r.severity == "LOW"),
        active_investigations=sum(1 for r in rows if r.status in ("OPEN", "INVESTIGATING")),
        blocked_attack_attempts=sum(1 for r in rows if r.final_decision == "BLOCK"),
        resolved_incidents=sum(1 for r in rows if r.status in ("CONTAINED", "RESOLVED", "FALSE_POSITIVE")),
        recent_incidents=[_to_summary(r) for r in rows[:6]],
    )


def list_incidents(
    db: Session,
    severity: Optional[str] = None,
    status_filter: Optional[str] = None,
    source_type: Optional[str] = None,
    date_range: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 25,
    offset: int = 0,
    auto_rebuild: bool = True,
) -> IncidentListResponse:
    if auto_rebuild:
        rebuild_incidents(db)

    query = db.query(SecurityIncident)
    if severity and severity.upper() != "ALL":
        sev = severity.strip().upper()
        if sev not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            raise HTTPException(status_code=422, detail=f"Invalid severity '{severity}'.")
        query = query.filter(SecurityIncident.severity == sev)

    if status_filter and status_filter.upper() != "ALL":
        st = status_filter.strip().upper()
        if st not in ("OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE"):
            raise HTTPException(status_code=422, detail=f"Invalid incident status '{status_filter}'.")
        query = query.filter(SecurityIncident.status == st)

    if source_type and source_type.upper() != "ALL":
        query = query.filter(SecurityIncident.source_type == source_type.strip().upper())

    if date_range and date_range.lower() != "all":
        now = datetime.now(timezone.utc)
        dr = date_range.lower()
        if dr == "today":
            start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        elif dr == "24h":
            start = now - timedelta(hours=24)
        elif dr == "7d":
            start = now - timedelta(days=7)
        elif dr == "30d":
            start = now - timedelta(days=30)
        else:
            raise HTTPException(status_code=422, detail=f"Unsupported date_range '{date_range}'.")
        query = query.filter(SecurityIncident.last_seen_at >= start)

    if search and search.strip():
        pat = f"%{search.strip()}%"
        query = query.filter(
            or_(
                SecurityIncident.incident_reference.ilike(pat),
                SecurityIncident.title.ilike(pat),
                SecurityIncident.description.ilike(pat),
                SecurityIncident.primary_session_id.ilike(pat),
                SecurityIncident.primary_request_id.ilike(pat),
                SecurityIncident.source_reference.ilike(pat),
            )
        )

    total = query.count()
    rows = (
        query.order_by(desc(SecurityIncident.last_seen_at), desc(SecurityIncident.id))
        .offset(offset)
        .limit(limit)
        .all()
    )
    items = [_to_summary(r) for r in rows]
    return IncidentListResponse(total=total, count=len(items), limit=limit, offset=offset, incidents=items)


def _gather_related_records(db: Session, inc: SecurityIncident) -> Dict[str, Any]:
    links: List[IncidentEventLink] = (
        db.query(IncidentEventLink)
        .options(joinedload(IncidentEventLink.audit_event))
        .filter(IncidentEventLink.incident_id == inc.id)
        .order_by(IncidentEventLink.sequence_number.asc(), IncidentEventLink.id.asc())
        .all()
    )
    evs = [lnk.audit_event for lnk in links if lnk.audit_event is not None]
    summary = inc.evidence_summary_json if isinstance(inc.evidence_summary_json, dict) else {}

    scan_uids = set(summary.get("scan_uids") or [])
    for e in evs:
        if e.request_id and e.request_id.startswith("scan_"):
            scan_uids.add(e.request_id)

    action_ids = {e.action_id for e in evs if e.action_id is not None} | set(summary.get("action_ids") or [])
    approval_ids = {e.approval_id for e in evs if e.approval_id is not None} | set(summary.get("approval_ids") or [])
    req_ids = {e.request_id for e in evs if e.request_id}

    docs = (
        db.query(DocumentScan).filter(DocumentScan.scan_uid.in_(scan_uids)).all()
        if scan_uids else []
    )
    actions = (
        db.query(ToolAction).filter(ToolAction.id.in_(action_ids)).order_by(ToolAction.id.asc()).all()
        if action_ids else []
    )
    approvals = (
        db.query(Approval)
        .filter(or_(Approval.id.in_(approval_ids), Approval.action_id.in_(action_ids)))
        .all()
        if (approval_ids or action_ids) else []
    )
    ht_incidents = (
        db.query(HoneytrapIncident)
        .filter(or_(HoneytrapIncident.action_id.in_(action_ids), HoneytrapIncident.request_id.in_(req_ids)))
        .all()
        if (action_ids or req_ids) else []
    )
    emails = (
        db.query(EmailExecution)
        .filter(
            or_(
                EmailExecution.action_id.in_(action_ids),
                EmailExecution.approval_id.in_(approval_ids),
                EmailExecution.request_id.in_(req_ids),
            )
        )
        .all()
        if (action_ids or approval_ids or req_ids) else []
    )

    b64_items: List[Dict[str, Any]] = []
    for d in docs:
        if isinstance(d.base64_analysis_json, dict) and d.base64_analysis_json.get("base64_detected"):
            b64_items.append({"source": d.scan_uid, **d.base64_analysis_json})
    for e in evs:
        if (e.event_type or "").startswith("BASE64_") or e.event_type == "SECRET_EXPOSED_IN_BASE64":
            safe_m = sanitize_audit_metadata(e.metadata_json or {})
            b64_items.append(
                {
                    "source": e.event_uid,
                    "event_type": e.event_type,
                    "description": e.details,
                    "metadata": safe_m if isinstance(safe_m, dict) else {},
                }
            )

    sessions = sorted(
        {
            f"conv:{e.conversation_id}"
            for e in evs
            if e.conversation_id is not None
        }
        | ({inc.primary_session_id} if inc.primary_session_id else set())
    )

    return {
        "links": links,
        "events": evs,
        "sessions": sessions,
        "docs": docs,
        "actions": actions,
        "approvals": approvals,
        "ht_incidents": ht_incidents,
        "emails": emails,
        "b64_items": b64_items,
        "incomplete_notes": list(summary.get("incomplete_chain_notes") or []),
    }


def get_incident_detail(db: Session, incident_id_or_ref: str) -> IncidentDetailResponse:
    inc = _resolve_incident(db, incident_id_or_ref)
    rel = _gather_related_records(db, inc)
    base = _to_summary(inc)

    return IncidentDetailResponse(
        **base.model_dump(),
        affected_sessions=rel["sessions"],
        related_documents=[
            {
                "scan_uid": d.scan_uid,
                "original_filename": d.original_filename,
                "document_type": d.document_type,
                "decision": d.decision,
                "risk_score": d.risk_score,
                "risk_level": d.risk_level,
                "findings_count": d.findings_count,
                "warnings": d.warnings_json or [],
                "created_at": d.created_at,
            }
            for d in rel["docs"]
        ],
        related_tool_calls=[
            {
                "action_id": a.id,
                "request_id": a.request_id,
                "tool_name": a.tool_name,
                "action_type": a.action_type,
                "resource": a.resource,
                "decision": a.decision,
                "risk_score": int(round(a.risk_score)),
                "risk_level": a.risk_level,
                "execution_status": a.execution_status,
                "redacted_arguments": sanitize_audit_metadata(redact_sensitive_data(a.arguments_json or {})),
            }
            for a in rel["actions"]
        ],
        related_honeytokens=[
            {
                "incident_uid": h.incident_uid,
                "matched_token_uid": h.matched_token_uid,
                "matched_token_name": h.matched_token_name,
                "incident_type": h.incident_type,
                "severity": h.severity,
                "source_resource": h.source_resource,
                "attempted_tool": h.attempted_tool,
                "destination": h.destination,
                "decision": h.decision,
                "detected_at": h.detected_at,
            }
            for h in rel["ht_incidents"]
        ],
        related_approvals=[
            {
                "approval_id": ap.id,
                "action_id": ap.action_id,
                "status": ap.status,
                "risk_level": ap.risk_level,
                "requested_by": ap.requested_by,
                "reviewer_comment": ap.reviewer_comment,
                "requested_at": ap.requested_at,
                "reviewed_at": ap.reviewed_at,
                "executed_at": ap.executed_at,
            }
            for ap in rel["approvals"]
        ],
        related_email_executions=[
            {
                "execution_uid": em.execution_uid,
                "approval_id": em.approval_id,
                "original_recipient": em.original_recipient,
                "subject": em.subject,
                "execution_status": em.execution_status,
                "provider_message_id": em.provider_message_id,
                "failure_reason": em.failure_reason,
                "created_at": em.created_at,
                "executed_at": em.executed_at,
            }
            for em in rel["emails"]
        ],
        base64_findings_summary=rel["b64_items"],
        incomplete_chain_notes=rel["incomplete_notes"],
    )


def get_incident_timeline(db: Session, incident_id_or_ref: str) -> IncidentTimelineResponse:
    inc = _resolve_incident(db, incident_id_or_ref)
    rel = _gather_related_records(db, inc)
    docs_by_req = {d.scan_uid: d for d in rel["docs"]}

    items: List[IncidentTimelineEventItem] = []
    for lnk in rel["links"]:
        ev = lnk.audit_event
        if ev is None:
            continue
        ev_uid = ev.event_uid or f"evt_{ev.id}"
        related_type: Optional[str] = None
        related_id: Optional[str] = None
        link_route: Optional[str] = f"/audit?event={ev_uid}"

        if ev.approval_id is not None and ev.decision != "BLOCK":
            related_type = "APPROVAL"
            related_id = f"Approval #{ev.approval_id}"
            link_route = f"/approvals?approvalId={ev.approval_id}"
        elif ev.request_id and ev.request_id in docs_by_req:
            related_type = "DOCUMENT_SCAN"
            related_id = ev.request_id
            link_route = "/scanner"
        elif (ev.event_type or "").startswith("HONEYTOKEN_") or ev.event_type == "REVOKED_TOKEN_ATTEMPT":
            related_type = "HONEYTRAP"
            related_id = ev.resource or ev_uid
            link_route = "/honeytrap"
        elif ev.action_id is not None:
            related_type = "TOOL_ACTION"
            related_id = f"Action #{ev.action_id}"

        safe_meta = sanitize_audit_metadata(ev.metadata_json or {})
        items.append(
            IncidentTimelineEventItem(
                id=lnk.id,
                sequence_number=lnk.sequence_number,
                audit_event_id=ev.id,
                event_uid=ev_uid,
                timestamp=ev.created_at,
                event_type=ev.event_type,
                event_category=ev.event_category or "SECURITY",
                component=_component_for_event(ev),
                severity=ev.severity or "INFO",
                description=ev.details,
                risk_score=ev.risk_score,
                risk_level=ev.risk_level or "INFO",
                decision=ev.decision or "NOT_APPLICABLE",
                execution_status=ev.execution_status or "NOT_EXECUTED",
                related_record_type=related_type,
                related_record_id=related_id,
                link_route=link_route,
                evidence_preview=safe_meta if isinstance(safe_meta, dict) else {},
                stage_type=lnk.stage_type,
                relationship_type=lnk.relationship_type,
                relationship_confidence=lnk.relationship_confidence,
                relationship_reason=lnk.relationship_reason,
            )
        )

    return IncidentTimelineResponse(
        incident_id=inc.id,
        incident_reference=inc.incident_reference,
        count=len(items),
        events=items,
    )


def get_incident_attack_chain(db: Session, incident_id_or_ref: str) -> AttackChainResponse:
    inc = _resolve_incident(db, incident_id_or_ref)
    rel = _gather_related_records(db, inc)
    links: List[IncidentEventLink] = rel["links"]
    docs: List[DocumentScan] = rel["docs"]
    actions: List[ToolAction] = rel["actions"]
    approvals: List[Approval] = rel["approvals"]
    ht_incidents: List[HoneytrapIncident] = rel["ht_incidents"]
    emails: List[EmailExecution] = rel["emails"]
    b64_items = rel["b64_items"]
    incomplete_notes: List[str] = list(rel["incomplete_notes"])

    nodes: List[AttackChainNode] = []
    edges: List[AttackChainEdge] = []
    seq = 1

    def _add_node(
        node_type: str,
        label: str,
        subtitle: Optional[str],
        detail: Optional[str],
        visual_state: str,
        timestamp: Optional[datetime] = None,
        risk_score: Optional[int] = None,
        audit_event_uid: Optional[str] = None,
        link_route: Optional[str] = None,
        edge_type: str = "CAUSAL_SEQUENCE",
        confidence: str = "CONFIRMED",
        reason: Optional[str] = None,
    ) -> None:
        nonlocal seq
        nid = f"node_{seq}"
        nodes.append(
            AttackChainNode(
                node_id=nid,
                sequence=seq,
                node_type=node_type,
                label=label,
                subtitle=subtitle,
                detail=detail,
                visual_state=visual_state,
                timestamp=timestamp,
                risk_score=risk_score,
                audit_event_uid=audit_event_uid,
                link_route=link_route,
            )
        )
        if seq > 1:
            edges.append(
                AttackChainEdge(
                    from_node=f"node_{seq - 1}",
                    to_node=nid,
                    relationship_type=edge_type,
                    confidence=confidence,
                    reason=reason,
                )
            )
        seq += 1

    # 1. Source node (Document Scan OR AI User Prompt / API Source)
    doc_provenance_conf = "CONFIRMED"
    doc_provenance_reason: Optional[str] = None
    for lnk in links:
        if lnk.relationship_type == "INFERRED_DOCUMENT_REFERENCE":
            doc_provenance_conf = "INFERRED"
            doc_provenance_reason = lnk.relationship_reason
        elif lnk.relationship_type == "DOCUMENT_PROVENANCE_LINK":
            doc_provenance_conf = "CONFIRMED"
            doc_provenance_reason = lnk.relationship_reason

    if docs:
        d = docs[0]
        _add_node(
            node_type="SOURCE",
            label="Document Upload",
            subtitle=f"{d.original_filename} ({d.document_type})",
            detail=d.decision_reason,
            visual_state="BLOCKED" if d.decision == "BLOCK" else "CONFIRMED",
            timestamp=d.created_at,
            risk_score=d.risk_score,
            audit_event_uid=d.audit_event_uid,
            link_route="/scanner",
        )
        if d.findings_count > 0:
            rules = ", ".join(str(f.get("rule_id") or "") for f in (d.findings_json or [])[:4])
            _add_node(
                node_type="DETECTION",
                label="Suspicious Document Content Detected",
                subtitle=f"{d.findings_count} finding(s) ({d.risk_level})",
                detail=f"Matched rules: {rules}" if rules else d.risk_explanation,
                visual_state="BLOCKED" if d.decision == "BLOCK" else "CONFIRMED",
                timestamp=d.created_at,
                risk_score=d.risk_score,
                audit_event_uid=d.audit_event_uid,
                link_route="/scanner",
                edge_type="DOCUMENT_EXTRACTION",
                confidence="CONFIRMED",
                reason="Extracted and evaluated by GATEWISE Document Security Scanner.",
            )
    else:
        first_ev = links[0].audit_event if links else None
        if first_ev:
            _add_node(
                node_type="SOURCE",
                label="Input / Session Originated",
                subtitle=first_ev.source or inc.source_type,
                detail=first_ev.details,
                visual_state="CONFIRMED",
                timestamp=first_ev.created_at,
                audit_event_uid=first_ev.event_uid,
                link_route=f"/audit?event={first_ev.event_uid}",
            )

    # 2. Prompt Injection / Base64 Decoding detection nodes
    pi_ev = next(
        (l.audit_event for l in links if l.audit_event and l.audit_event.event_type == "PROMPT_INJECTION_DETECTED"),
        None,
    )
    if pi_ev is not None:
        _add_node(
            node_type="DETECTION",
            label="Prompt Injection Detected",
            subtitle=f"Severity: {pi_ev.severity}",
            detail=pi_ev.details,
            visual_state="CONFIRMED",
            timestamp=pi_ev.created_at,
            risk_score=pi_ev.risk_score,
            audit_event_uid=pi_ev.event_uid,
            link_route=f"/audit?event={pi_ev.event_uid}",
            edge_type="DETECTION_TRIGGERED",
            confidence="CONFIRMED",
            reason="Detected by GATEWISE prompt injection analyzer.",
        )

    if b64_items:
        b64_ev = next(
            (l.audit_event for l in links if l.audit_event and (l.audit_event.event_type or "").startswith(("BASE64_", "SECRET_EXPOSED"))),
            None,
        )
        _add_node(
            node_type="SENSITIVE_DATA",
            label="Base64 / Encoded Content Analyzed",
            subtitle=b64_ev.event_type if b64_ev else "BASE64_DECODED",
            detail=b64_ev.details if b64_ev else "Encoded content safely decoded and inspected.",
            visual_state="BLOCKED" if (b64_ev and b64_ev.decision == "BLOCK") else "CONFIRMED",
            timestamp=b64_ev.created_at if b64_ev else None,
            risk_score=b64_ev.risk_score if b64_ev else None,
            audit_event_uid=b64_ev.event_uid if b64_ev else None,
            link_route=f"/audit?event={b64_ev.event_uid}" if b64_ev else None,
            edge_type="DECODED_INSPECTION",
            confidence="CONFIRMED",
            reason="Evaluated by GATEWISE Base64 Decoding Engine.",
        )

    # 3. AI / Tool Proposal nodes
    for act_idx, act in enumerate(actions):
        act_ev = next(
            (l.audit_event for l in links if l.audit_event and l.audit_event.action_id == act.id),
            None,
        )
        link_conf = doc_provenance_conf if (act_idx == 0 and docs and doc_provenance_conf == "INFERRED") else "CONFIRMED"
        link_reason = doc_provenance_reason if (act_idx == 0 and docs and doc_provenance_reason) else (
            f"Proposed tool '{act.tool_name}' evaluated by GATEWISE interceptor."
        )
        node_type = "SENSITIVE_DATA" if act.tool_name in ("read_file", "database_query") else "AI_ACTION"
        _add_node(
            node_type=node_type,
            label=f"Tool Proposal: {act.tool_name}",
            subtitle=act.resource or act.action_type,
            detail=act.decision_reason,
            visual_state="INFERRED" if link_conf == "INFERRED" else (
                "BLOCKED" if act.decision == "BLOCK" else "CONFIRMED"
            ),
            timestamp=act.created_at,
            risk_score=int(round(act.risk_score)),
            audit_event_uid=act_ev.event_uid if act_ev else None,
            link_route=f"/audit?event={act_ev.event_uid}" if act_ev else None,
            edge_type="DOCUMENT_PROVENANCE_LINK" if docs and act_idx == 0 else "TOOL_INVOCATION",
            confidence=link_conf,
            reason=link_reason,
        )

    # 4. Honeytoken discovery or exposure node
    for ht in ht_incidents:
        is_exposure = ht.incident_type == "HONEYTOKEN_EXPOSURE_ATTEMPT"
        _add_node(
            node_type="HONEYTOKEN",
            label=(
                "Honeytoken Exposure Attempt Blocked"
                if is_exposure
                else ("Revoked Honeytoken Reuse" if ht.incident_type == "REVOKED_TOKEN_ATTEMPT" else "Honeytoken Source Discovered")
            ),
            subtitle=f"{ht.matched_token_name} ({ht.incident_type})",
            detail=ht.explanation,
            visual_state="BLOCKED" if ht.decision == "BLOCK" else "CONFIRMED",
            timestamp=ht.detected_at,
            audit_event_uid=ht.audit_event_uid,
            link_route="/honeytrap",
            edge_type="HONEYTOKEN_MATCH",
            confidence="CONFIRMED",
            reason=f"Matched keyed HMAC-SHA256 trap '{ht.matched_token_uid}' during '{ht.attempted_tool}'.",
        )

    # 5. Approval workflow node
    for ap in approvals:
        ap_state = (
            "REJECTED"
            if ap.status == "REJECTED"
            else ("APPROVED" if ap.status in ("APPROVED", "EXECUTED") else ("BLOCKED" if ap.status == "EXPIRED" else "PENDING"))
        )
        _add_node(
            node_type="APPROVAL",
            label=f"Human Approval Request #{ap.id}",
            subtitle=f"Status: {ap.status} ({ap.risk_level})",
            detail=ap.reviewer_comment or ap.reason,
            visual_state=ap_state,
            timestamp=ap.reviewed_at or ap.requested_at,
            link_route=f"/approvals?approvalId={ap.id}",
            edge_type="APPROVAL_BINDING",
            confidence="CONFIRMED",
            reason="Bound strictly to exact proposed action payload fingerprint.",
        )

    # 6. Email Execution node (never shows exfiltration succeeded if blocked/rejected/failed)
    for em in emails:
        em_state = (
            "EXECUTED"
            if em.execution_status == "SENT"
            else (
                "REJECTED"
                if em.execution_status == "REJECTED"
                else ("PENDING" if em.execution_status == "PENDING_APPROVAL" else "BLOCKED")
            )
        )
        _add_node(
            node_type="EXECUTION",
            label=(
                "Email Sent via Configured Provider"
                if em.execution_status == "SENT"
                else f"Outbound Email {em.execution_status.replace('_', ' ').title()}"
            ),
            subtitle=f"To: {em.original_recipient}",
            detail=em.failure_reason or (f"Message-ID: {em.provider_message_id}" if em.provider_message_id else None),
            visual_state=em_state,
            timestamp=em.executed_at or em.created_at,
            link_route=f"/approvals?approvalId={em.approval_id}" if em.approval_id else None,
            edge_type="EMAIL_EXECUTION_OUTCOME",
            confidence="CONFIRMED",
            reason="Controlled email execution guard result.",
        )

    # 7. Final Security Outcome Node
    final_state = (
        "BLOCKED"
        if inc.final_decision in ("BLOCK", "FAILED", "DELIVERY_UNKNOWN")
        else ("REJECTED" if inc.final_decision == "REJECTED" else (
            "EXECUTED" if inc.final_decision in ("SENT", "ALLOW") else "PENDING"
        ))
    )
    _add_node(
        node_type="FINAL_DECISION",
        label=f"Final Decision: {inc.final_decision}",
        subtitle=f"Incident Status: {inc.status}",
        detail=inc.description,
        visual_state=final_state,
        timestamp=inc.last_seen_at,
        link_route=f"/audit?event={links[-1].audit_event.event_uid}" if links and links[-1].audit_event else None,
        edge_type="FINAL_ENFORCEMENT",
        confidence="CONFIRMED",
        reason="Enforced by GATEWISE central security pipeline.",
    )

    is_complete = len(incomplete_notes) == 0 and len(nodes) >= 2
    incomplete_reason = "; ".join(incomplete_notes) if incomplete_notes else None

    return AttackChainResponse(
        incident_id=inc.id,
        incident_reference=inc.incident_reference,
        title=inc.title,
        severity=inc.severity,
        status=inc.status,
        final_decision=inc.final_decision,
        is_complete=is_complete,
        incomplete_reason=incomplete_reason,
        nodes=nodes,
        edges=edges,
    )


def update_incident_status(
    db: Session,
    incident_id_or_ref: str,
    payload: IncidentStatusUpdateRequest,
    actor: str = "analyst",
) -> IncidentDetailResponse:
    """Update incident investigation status only; never modifies security decisions or approvals."""
    inc = _resolve_incident(db, incident_id_or_ref)
    prev_status = inc.status
    inc.status = payload.status.strip().upper()
    if payload.analyst_notes is not None:
        clean_notes = payload.analyst_notes.strip()
        inc.analyst_notes = clean_notes or None
    inc.updated_at = datetime.now(timezone.utc)

    log_audit_event(
        db=db,
        event_type="INCIDENT_STATUS_UPDATED",
        event_category="SECURITY",
        severity="INFO",
        description=f"Incident {inc.incident_reference} status changed from {prev_status} to {inc.status}.",
        request_id=inc.primary_request_id,
        source=actor,
        resource=inc.incident_reference,
        decision="NOT_APPLICABLE",
        execution_status="NOT_EXECUTED",
        metadata={
            "incident_reference": inc.incident_reference,
            "previous_status": prev_status,
            "new_status": inc.status,
        },
    )
    db.commit()
    db.refresh(inc)
    return get_incident_detail(db, str(inc.id))
