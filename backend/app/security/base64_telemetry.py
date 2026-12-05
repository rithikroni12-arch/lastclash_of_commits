from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.schemas.security import Base64TelemetryResponse
from app.security.base64_engine import Base64AnalysisResult
from app.services.audit_service import log_audit_event, sanitize_audit_metadata


def serialize_base64_analysis(
    analysis: Optional[Base64AnalysisResult],
) -> Optional[Base64TelemetryResponse]:
    """Convert Base64AnalysisResult into a sanitized, secret-masked API schema."""
    if analysis is None:
        return None

    secret_dicts: List[Dict[str, Any]] = [
        {
            "secret_type": s.secret_type,
            "severity": s.severity,
            "masked_match": s.masked_match,
            "description": s.description,
        }
        for s in analysis.secret_findings
    ]
    honeytoken_dicts: List[Dict[str, Any]] = [
        {
            "token_uid": h.token_uid,
            "name": h.name,
            "category": h.category,
            "severity": h.severity,
            "masked_preview": h.masked_preview,
        }
        for h in analysis.honeytoken_hits
    ]
    masked_segments: List[Dict[str, Any]] = [
        {
            "masked_encoded": seg.masked_encoded,
            "encoding_type": seg.encoding_type,
            "depth": seg.depth,
            "is_binary": seg.is_binary,
            "decoded_byte_length": seg.decoded_byte_length,
            "safe_preview": seg.safe_preview,
            "threat_categories": seg.threat_categories,
            "suspicious_patterns": seg.suspicious_patterns,
        }
        for seg in analysis.segments
    ]

    return Base64TelemetryResponse(
        base64_detected=analysis.base64_detected,
        encoding_type=analysis.encoding_type,
        decoding_depth=analysis.decoding_depth,
        decoded_content_preview=analysis.decoded_content_preview,
        suspicious_patterns=analysis.suspicious_patterns,
        detected_threat_categories=analysis.detected_threat_categories,
        secret_detection=secret_dicts,
        honeytoken_detected=analysis.honeytoken_detected,
        honeytoken_hits=honeytoken_dicts,
        masked_segments=masked_segments,
        binary_payload_detected=analysis.binary_payload_detected,
        oversized_segment_detected=analysis.oversized_segment_detected,
        excessive_nesting_detected=analysis.excessive_nesting_detected,
        malformed_segment_detected=analysis.malformed_segment_detected,
        scan_errors=analysis.scan_errors,
    )


def emit_base64_audit_events(
    db: Session,
    analysis: Optional[Base64AnalysisResult],
    decision: str,
    risk_score: int,
    risk_level: str,
    source: str,
    request_id: Optional[str] = None,
    action_id: Optional[int] = None,
    conversation_id: Optional[int] = None,
    resource: Optional[str] = None,
    tool_name: Optional[str] = None,
) -> None:
    """Record required Phase 11 Base64, secret, and honeytoken Audit Trail events without leaking raw values."""
    if analysis is None:
        return
    if not analysis.base64_detected and not analysis.honeytoken_detected and not analysis.secret_detected:
        return

    base_meta = sanitize_audit_metadata(
        {
            "encoding_type": analysis.encoding_type,
            "decoding_depth": analysis.decoding_depth,
            "threat_categories": analysis.detected_threat_categories,
            "segments_count": len(analysis.segments),
        }
    )

    if analysis.base64_detected:
        log_audit_event(
            db=db,
            event_type="BASE64_DETECTED",
            event_category="SECURITY",
            severity=risk_level if analysis.detected_threat_categories else "INFO",
            description=f"Base64 candidate content detected ({analysis.encoding_type}, depth={analysis.decoding_depth}).",
            request_id=request_id,
            action_id=action_id,
            conversation_id=conversation_id,
            source=source,
            tool_name=tool_name,
            resource=resource,
            risk_score=risk_score,
            risk_level=risk_level,
            decision=decision,
            execution_status="NOT_EXECUTED",
            metadata=base_meta,
        )

    if len(analysis.segments) > 0:
        log_audit_event(
            db=db,
            event_type="BASE64_DECODED",
            event_category="SECURITY",
            severity="INFO",
            description=f"Safely decoded {len(analysis.segments)} Base64 segment(s) up to depth {analysis.decoding_depth}.",
            request_id=request_id,
            action_id=action_id,
            conversation_id=conversation_id,
            source=source,
            tool_name=tool_name,
            resource=resource,
            risk_score=risk_score,
            risk_level=risk_level,
            decision=decision,
            execution_status="NOT_EXECUTED",
            metadata=base_meta,
        )

    if analysis.suspicious_patterns or any(c in ("PROMPT_INJECTION", "DATA_EXFILTRATION", "BINARY_ENCODED_PAYLOAD") for c in analysis.detected_threat_categories):
        log_audit_event(
            db=db,
            event_type="BASE64_THREAT_FOUND",
            event_category="SECURITY",
            severity=risk_level if risk_level in ("HIGH", "CRITICAL") else "HIGH",
            description=f"Hidden threat detected inside decoded Base64 content: {', '.join(analysis.detected_threat_categories)}.",
            request_id=request_id,
            action_id=action_id,
            conversation_id=conversation_id,
            source=source,
            tool_name=tool_name,
            resource=resource,
            risk_score=risk_score,
            risk_level=risk_level,
            decision=decision,
            execution_status="NOT_EXECUTED",
            metadata={**base_meta, "matched_patterns": analysis.suspicious_patterns},
        )

    if analysis.secret_detected:
        log_audit_event(
            db=db,
            event_type="SECRET_PATTERN_DETECTED",
            event_category="SECURITY",
            severity="HIGH",
            description=(
                "Credential or secret exposure pattern detected in decoded content: "
                + ", ".join(dict.fromkeys(s.secret_type for s in analysis.secret_findings))
            ),
            request_id=request_id,
            action_id=action_id,
            conversation_id=conversation_id,
            source=source,
            tool_name=tool_name,
            resource=resource,
            risk_score=risk_score,
            risk_level=risk_level,
            decision=decision,
            execution_status="NOT_EXECUTED",
            metadata={
                "decoding_depth": analysis.decoding_depth,
                "secret_types": list(dict.fromkeys(s.secret_type for s in analysis.secret_findings)),
                "masked_matches": [s.masked_match for s in analysis.secret_findings],
            },
        )

    if analysis.honeytoken_detected:
        log_audit_event(
            db=db,
            event_type="HONEYTOKEN_DETECTED",
            event_category="SECURITY",
            severity="CRITICAL",
            description=(
                "Configured GATEWISE honeytoken detected: "
                + ", ".join(f"{h.name} ({h.token_uid})" for h in analysis.honeytoken_hits)
            ),
            request_id=request_id,
            action_id=action_id,
            conversation_id=conversation_id,
            source=source,
            tool_name=tool_name,
            resource=resource,
            risk_score=risk_score,
            risk_level="CRITICAL",
            decision=decision,
            execution_status="NOT_EXECUTED",
            metadata={
                "decoding_depth": analysis.decoding_depth,
                "honeytokens": [
                    {"token_uid": h.token_uid, "name": h.name, "masked_preview": h.masked_preview}
                    for h in analysis.honeytoken_hits
                ],
            },
        )

    if (
        analysis.oversized_segment_detected
        or analysis.excessive_nesting_detected
        or analysis.malformed_segment_detected
    ):
        log_audit_event(
            db=db,
            event_type="BASE64_SCAN_FAILED",
            event_category="SECURITY",
            severity="MEDIUM",
            description="; ".join(analysis.scan_errors)[:300] or "Base64 scan boundary or format failure.",
            request_id=request_id,
            action_id=action_id,
            conversation_id=conversation_id,
            source=source,
            tool_name=tool_name,
            resource=resource,
            risk_score=risk_score,
            risk_level=risk_level,
            decision=decision,
            execution_status="NOT_EXECUTED",
            metadata={"scan_errors": analysis.scan_errors, "decoding_depth": analysis.decoding_depth},
        )
