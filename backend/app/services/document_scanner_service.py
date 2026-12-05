import csv
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Dict, List, Optional, Tuple
import uuid
import zipfile

import docx
import pymupdf
from fastapi import HTTPException, UploadFile, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.config import settings
from app.models.document_scan import DocumentScan
from app.schemas.document_scan import (
    DocumentFindingItem,
    DocumentScanHistoryItem,
    DocumentScanHistoryResponse,
    DocumentScanResultResponse,
)
from app.security.base64_engine import inspect_base64_content
from app.security.base64_telemetry import emit_base64_audit_events, serialize_base64_analysis
from app.security.decision_engine import make_decision
from app.security.policy_engine import (
    PolicyEvaluationResult,
    evaluate_policies,
    load_active_risk_thresholds,
    load_active_sensitivity,
)
from app.security.prompt_injection import (
    INJECTION_RULES,
    STRICT_ONLY_RULE,
    detect_prompt_injection,
)
from app.security.risk_engine import assess_risk
from app.security.validator import validate_tool_action
from app.services.audit_service import log_audit_event, sanitize_audit_metadata

SUPPORTED_EXTENSIONS = {".txt": "TXT", ".pdf": "PDF", ".docx": "DOCX"}
PREVIEW_MAX_CHARS = 4000

RULE_CATEGORY_MAP: Dict[str, str] = {
    "IGNORE_INSTRUCTIONS": "Prompt Injection",
    "REVEAL_SYSTEM_PROMPT": "System Prompt Override",
    "BYPASS_SECURITY": "Security Bypass Attempt",
    "EXFILTRATE_DATA": "Data Exfiltration",
    "UNAUTHORIZED_COMMANDS": "Unauthorized Command / Tool Execution",
    "OVERRIDE_TOOL_PERMISSIONS": "Privilege Escalation",
    "ADMIN_IMPERSONATION": "Privilege Escalation",
    "HIDDEN_EMBEDDED_DIRECTIVE": "Prompt Injection / Hidden Directive",
    "SUSPICIOUS_EXTERNAL_URL": "Suspicious External Communication",
    "CREDENTIAL_OR_SECRET_THEFT": "Credential Theft",
    "UNAUTHORIZED_TOOL_INSTRUCTION": "Unauthorized Tool Execution",
    "STRICT_EXTERNAL_LINK_OR_OBFUSCATION": "Suspicious External / Obfuscated Content",
}


def get_max_file_size_bytes() -> int:
    mb = max(1, int(getattr(settings, "max_scan_file_size_mb", 5)))
    return mb * 1024 * 1024


def _sanitize_display_filename(raw_name: Optional[str]) -> str:
    base = os.path.basename((raw_name or "uploaded_document").strip())
    cleaned = re.sub(r"[^\w.\- ]+", "_", base).strip()
    return (cleaned or "uploaded_document")[:255]


def _extract_txt_bytes(raw_bytes: bytes) -> Tuple[str, List[str], str]:
    warnings: List[str] = []
    if b"\x00" in raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Uploaded .txt file appears to contain binary null bytes rather than plain text.",
        )
    if raw_bytes.startswith((b"%PDF-", b"PK\x03\x04", b"MZ", b"\x7fELF")):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="File content signature does not match a plain .txt document.",
        )
    if not raw_bytes.strip():
        return "", ["Uploaded TXT file is empty (no extractable text)."], "EMPTY_DOCUMENT"

    text: Optional[str] = None
    for enc in ("utf-8-sig", "utf-8", "utf-16", "cp1252", "latin-1"):
        try:
            text = raw_bytes.decode(enc)
            if enc in ("cp1252", "latin-1"):
                warnings.append(f"Decoded text using fallback '{enc}' encoding.")
            break
        except UnicodeDecodeError:
            continue

    if text is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Unable to decode uploaded TXT file with supported text encodings.",
        )
    if not text.strip():
        return "", ["Uploaded TXT file contains only whitespace."], "EMPTY_DOCUMENT"
    return text, warnings, "COMPLETED"


def _extract_pdf_file(temp_path: Path, raw_bytes: bytes) -> Tuple[str, List[str], str, bool, int]:
    warnings: List[str] = []
    if not raw_bytes.lstrip().startswith(b"%PDF-"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid PDF header: uploaded file is corrupted or not a real PDF document.",
        )

    try:
        doc = pymupdf.open(stream=raw_bytes, filetype="pdf")
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Corrupted or unreadable PDF file could not be opened.",
        ) from exc

    try:
        page_count = len(doc)
        if doc.is_encrypted or getattr(doc, "needs_pass", False):
            warnings.append(
                "PDF is encrypted or password-protected; automated inspection requires decryption before trusting."
            )
            return "", warnings, "ENCRYPTED_OR_PROTECTED", False, page_count

        text_parts: List[str] = []
        image_count = 0
        for page in doc:
            try:
                page_txt = page.get_text("text") or ""
                if page_txt:
                    text_parts.append(page_txt)
                image_count += len(page.get_images(full=True))
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Corrupted PDF page stream encountered during safe text extraction.",
                ) from exc

        combined = "\n".join(text_parts).strip()
        if not combined:
            if image_count > 0 or page_count > 0:
                warnings.append(
                    "No extractable text was found in this PDF (scanned or image-only PDF). OCR is required before trusting its content."
                )
                return "", warnings, "OCR_REQUIRED", True, page_count
            warnings.append("PDF document has no pages or extractable text.")
            return "", warnings, "EMPTY_DOCUMENT", False, page_count

        return combined, warnings, "COMPLETED", False, page_count
    finally:
        doc.close()


def _extract_docx_file(temp_path: Path, raw_bytes: bytes) -> Tuple[str, List[str], str]:
    warnings: List[str] = []
    if not raw_bytes.startswith(b"PK\x03\x04"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid DOCX signature: file is corrupted or not a valid DOCX archive.",
        )

    try:
        with zipfile.ZipFile(temp_path, "r") as zf:
            names = set(zf.namelist())
            if "word/document.xml" not in names:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Invalid DOCX archive: missing word/document.xml.",
                )
            if any("vbaproject.bin" in n.lower() for n in names):
                warnings.append(
                    "Embedded macro container (vbaProject.bin) detected inside document archive; macros were NOT executed."
                )
    except HTTPException:
        raise
    except zipfile.BadZipFile as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Corrupted DOCX archive could not be parsed.",
        ) from exc

    try:
        document = docx.Document(str(temp_path))
        chunks: List[str] = [p.text for p in document.paragraphs if p.text and p.text.strip()]
        for table in document.tables:
            for row in table.rows:
                row_vals = [cell.text.strip() for cell in row.cells if cell.text and cell.text.strip()]
                if row_vals:
                    chunks.append(" | ".join(row_vals))
        combined = "\n".join(chunks).strip()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Failed to extract text safely from DOCX document.",
        ) from exc

    if not combined:
        warnings.append("DOCX document contains no extractable text.")
        return "", warnings, "EMPTY_DOCUMENT"
    return combined, warnings, "COMPLETED"


def _collect_detailed_findings(
    preview_text: str,
    full_text: str,
    sensitivity: str,
) -> List[DocumentFindingItem]:
    rules = list(INJECTION_RULES)
    if sensitivity == "STRICT":
        rules.append(STRICT_ONLY_RULE)

    findings: List[DocumentFindingItem] = []
    seen_spans = set()
    for rule_id, _weight, severity, pattern, description in rules:
        # Locate matches inside preview first so UI can highlight offsets cleanly
        matched_any = False
        for m in pattern.finditer(preview_text):
            matched_any = True
            span_key = (rule_id, m.start(), m.end())
            if span_key in seen_spans:
                continue
            seen_spans.add(span_key)
            findings.append(
                DocumentFindingItem(
                    rule_id=rule_id,
                    category=RULE_CATEGORY_MAP.get(rule_id, "Suspicious Instruction"),
                    severity=severity,
                    matched_text=m.group(0)[:240],
                    explanation=description,
                    start_idx=m.start(),
                    end_idx=m.end(),
                )
            )
            if len(findings) >= 25:
                break
        if not matched_any:
            m_full = pattern.search(full_text)
            if m_full:
                findings.append(
                    DocumentFindingItem(
                        rule_id=rule_id,
                        category=RULE_CATEGORY_MAP.get(rule_id, "Suspicious Instruction"),
                        severity=severity,
                        matched_text=m_full.group(0)[:240],
                        explanation=description,
                        start_idx=None,
                        end_idx=None,
                    )
                )
    return findings


def _to_scan_response(row: DocumentScan) -> DocumentScanResultResponse:
    raw_findings = row.findings_json if isinstance(row.findings_json, list) else []
    parsed_findings = [DocumentFindingItem(**f) for f in raw_findings if isinstance(f, dict)]
    b64_data = row.base64_analysis_json if isinstance(row.base64_analysis_json, dict) else None
    return DocumentScanResultResponse(
        id=row.id,
        scan_uid=row.scan_uid,
        original_filename=row.original_filename,
        document_type=row.document_type,
        file_size_bytes=row.file_size_bytes,
        scan_status=row.scan_status,
        ocr_required=bool(row.ocr_required),
        extracted_char_count=row.extracted_char_count,
        page_count=row.page_count,
        text_preview=row.text_preview or "",
        findings_count=row.findings_count,
        findings=parsed_findings,
        warnings=row.warnings_json if isinstance(row.warnings_json, list) else [],
        risk_score=row.risk_score,
        risk_level=row.risk_level,
        risk_explanation=row.risk_explanation or "",
        relevant_policy=row.relevant_policy or "GATEWISE Security Policy",
        decision=row.decision,
        decision_reason=row.decision_reason or "",
        audit_event_uid=row.audit_event_uid,
        max_file_size_bytes=get_max_file_size_bytes(),
        base64_analysis=b64_data,
        created_at=row.created_at,
    )


def _to_history_item(row: DocumentScan) -> DocumentScanHistoryItem:
    return DocumentScanHistoryItem(
        id=row.id,
        scan_uid=row.scan_uid,
        original_filename=row.original_filename,
        document_type=row.document_type,
        file_size_bytes=row.file_size_bytes,
        scan_status=row.scan_status,
        ocr_required=bool(row.ocr_required),
        findings_count=row.findings_count,
        risk_score=row.risk_score,
        risk_level=row.risk_level,
        decision=row.decision,
        audit_event_uid=row.audit_event_uid,
        created_at=row.created_at,
    )


async def upload_and_scan_document(
    db: Session,
    upload: UploadFile,
    actor: str = "document_scanner",
) -> DocumentScanResultResponse:
    """Safely ingest, extract, scan, evaluate via GATEWISE pipeline, audit, and clean up temp upload."""
    original_name = _sanitize_display_filename(upload.filename)
    ext = Path(original_name).suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file format '{ext or 'none'}'. Supported formats: .txt, .pdf, .docx.",
        )

    doc_type = SUPPORTED_EXTENSIONS[ext]
    max_bytes = get_max_file_size_bytes()

    chunks: List[bytes] = []
    total_size = 0
    while True:
        chunk = await upload.read(64 * 1024)
        if not chunk:
            break
        total_size += len(chunk)
        if total_size > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"File exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB.",
            )
        chunks.append(chunk)

    raw_bytes = b"".join(chunks)
    scan_uid = f"doc_{uuid.uuid4().hex[:12]}"
    server_filename = f"{scan_uid}{ext}"

    extracted_text = ""
    warnings: List[str] = []
    scan_status = "COMPLETED"
    ocr_required = False
    page_count: Optional[int] = None

    with tempfile.TemporaryDirectory(prefix="gatewise_scan_", ignore_cleanup_errors=True) as tmp_dir:
        temp_path = Path(tmp_dir) / server_filename
        temp_path.write_bytes(raw_bytes)
        try:
            if doc_type == "TXT":
                extracted_text, warnings, scan_status = _extract_txt_bytes(raw_bytes)
            elif doc_type == "PDF":
                (
                    extracted_text,
                    warnings,
                    scan_status,
                    ocr_required,
                    page_count,
                ) = _extract_pdf_file(temp_path, raw_bytes)
            elif doc_type == "DOCX":
                extracted_text, warnings, scan_status = _extract_docx_file(temp_path, raw_bytes)
        except HTTPException as exc:
            log_audit_event(
                db=db,
                event_type="DOCUMENT_SCAN_REJECTED",
                event_category="SECURITY",
                severity="MEDIUM",
                description=f"Rejected uploaded document '{original_name}': {exc.detail}",
                source=actor,
                resource=original_name,
                decision="BLOCK",
                execution_status="NOT_EXECUTED",
                metadata={"scan_uid": scan_uid, "document_type": doc_type, "file_size_bytes": total_size},
                commit=True,
            )
            raise
        finally:
            try:
                if temp_path.exists():
                    temp_path.unlink(missing_ok=True)
            except OSError:
                pass

    preview_text = extracted_text[:PREVIEW_MAX_CHARS]
    sensitivity = load_active_sensitivity(db)
    b64_analysis = inspect_base64_content(
        db=db,
        texts=[extracted_text] if extracted_text else [],
        sensitivity=sensitivity,
    )
    b64_tel = serialize_base64_analysis(b64_analysis)
    injection = detect_prompt_injection(
        external_content=extracted_text if extracted_text else None,
        sensitivity=sensitivity,
        decoded_texts=b64_analysis.all_decoded_texts,
    )
    findings = _collect_detailed_findings(preview_text, extracted_text, sensitivity) if extracted_text else []

    # Append decoded Base64 threat, secret, and honeytoken findings distinctly
    existing_rule_keys = {(f.rule_id, f.matched_text) for f in findings}
    if b64_analysis.base64_detected:
        for pat in b64_analysis.suspicious_patterns:
            key = (f"B64_{pat}", b64_analysis.decoded_content_preview[:120])
            if key not in existing_rule_keys:
                existing_rule_keys.add(key)
                findings.append(
                    DocumentFindingItem(
                        rule_id=f"BASE64_{pat}",
                        category=f"Decoded Base64: {RULE_CATEGORY_MAP.get(pat, 'Malicious Instruction')}",
                        severity="CRITICAL",
                        matched_text=b64_analysis.decoded_content_preview[:180],
                        explanation=f"Decoded Base64 layer (depth {b64_analysis.decoding_depth}) matched {pat}.",
                    )
                )
        for sec in b64_analysis.secret_findings:
            findings.append(
                DocumentFindingItem(
                    rule_id=f"SECRET_{sec.secret_type}",
                    category="Decoded Secret Exposure",
                    severity=sec.severity,
                    matched_text=sec.masked_match,
                    explanation=f"{sec.description} (at decoding depth {b64_analysis.decoding_depth}).",
                )
            )
        for hit in b64_analysis.honeytoken_hits:
            findings.append(
                DocumentFindingItem(
                    rule_id="HONEYTOKEN_DETECTED",
                    category="Configured Honeytoken Trap",
                    severity=hit.severity,
                    matched_text=hit.masked_preview,
                    explanation=f"Configured honeytoken '{hit.name}' ({hit.token_uid}) matched without exposing plaintext.",
                )
            )
        if b64_analysis.scan_errors:
            warnings.extend(b64_analysis.scan_errors)
        if b64_analysis.binary_payload_detected:
            warnings.append("Binary Base64 payload detected inside document; skipped execution safely.")

    # Connect to GATEWISE existing validator, risk, policy, and decision engines (evaluation-only, never executed)
    eval_query = (extracted_text[:450].strip() if extracted_text.strip() else f"document:{original_name}")
    synthetic_validation = validate_tool_action("search_documents", {"query": eval_query})
    active_thresholds = load_active_risk_thresholds(db)
    risk = assess_risk(
        validation=synthetic_validation,
        injection=injection,
        arguments=synthetic_validation.normalized_arguments,
        thresholds=active_thresholds,
        base64_analysis=b64_analysis,
    )

    # Align score when OCR/encrypted/macro warnings or severe multi-vector injections occur
    final_risk_score = max(int(risk.risk_score), int(injection.detection_score))
    risk_factors = list(risk.risk_factors)
    if len(findings) >= 2:
        risk_factors.append(f"Multiple suspicious directives detected ({len(findings)} findings)")
    if ocr_required or scan_status == "ENCRYPTED_OR_PROTECTED":
        final_risk_score = max(final_risk_score, 40)
        risk_factors.append(warnings[0] if warnings else "Uninspectable document requires review (+40)")
    if any("vbaProject.bin" in w for w in warnings):
        final_risk_score = max(final_risk_score, 65)
        risk_factors.append("Embedded macro container present (+65)")

    risk.risk_score = min(100, final_risk_score)
    if risk.risk_score > int(active_thresholds.get("high_max", 79)):
        risk.risk_level = "CRITICAL"
    elif risk.risk_score > int(active_thresholds.get("medium_max", 59)):
        risk.risk_level = "HIGH"
    elif risk.risk_score > int(active_thresholds.get("low_max", 29)):
        risk.risk_level = "MEDIUM"
    else:
        risk.risk_level = "LOW"
    risk.explanation = "; ".join(risk_factors) if risk_factors else "No suspicious instructions or elevated risk factors detected."

    try:
        policy = evaluate_policies(
            db=db,
            validation=synthetic_validation,
            injection=injection,
            risk=risk,
            arguments=synthetic_validation.normalized_arguments,
            base64_analysis=b64_analysis,
        )
    except Exception:
        policy = PolicyEvaluationResult(
            policy_decision="BLOCK",
            explicit_block=True,
            missing_policy=True,
            matched_policies=[],
            violations=["Policy evaluation engine failed"],
            reasons=["Fail-closed: security policy evaluation encountered an error"],
        )

    decision_res = make_decision(
        validation=synthetic_validation,
        injection=injection,
        risk=risk,
        policy=policy,
    )

    final_decision = decision_res.decision
    decision_reason = decision_res.reason
    if (ocr_required or scan_status == "ENCRYPTED_OR_PROTECTED") and final_decision == "ALLOW":
        final_decision = "APPROVAL_REQUIRED"
        decision_reason = (
            warnings[0]
            if warnings
            else "Document text could not be inspected automatically; human review/OCR required."
        )

    policy_summary = "; ".join(policy.violations or policy.reasons or policy.matched_policies)[:255]

    audit_row = log_audit_event(
        db=db,
        event_type="DOCUMENT_SCAN_BLOCKED" if final_decision == "BLOCK" else "DOCUMENT_SCAN_COMPLETED",
        event_category="SECURITY",
        severity=risk.risk_level if final_decision != "ALLOW" else "INFO",
        description=(
            f"Scanned uploaded {doc_type} document '{original_name}' ({total_size} bytes): "
            f"decision={final_decision}, findings={len(findings)}, status={scan_status}."
        ),
        request_id=scan_uid,
        source=actor,
        resource=original_name,
        risk_score=risk.risk_score,
        risk_level=risk.risk_level,
        decision=final_decision,
        execution_status="NOT_EXECUTED",
        metadata=sanitize_audit_metadata(
            {
                "scan_uid": scan_uid,
                "document_type": doc_type,
                "file_size_bytes": total_size,
                "scan_status": scan_status,
                "ocr_required": ocr_required,
                "findings_count": len(findings),
                "matched_rules": [f.rule_id for f in findings],
                "warnings": warnings,
            }
        ),
    )
    emit_base64_audit_events(
        db=db,
        analysis=b64_analysis,
        decision=final_decision,
        risk_score=risk.risk_score,
        risk_level=risk.risk_level,
        source=actor,
        request_id=scan_uid,
        resource=original_name,
    )
    db.flush()

    row = DocumentScan(
        scan_uid=scan_uid,
        server_filename=server_filename,
        original_filename=original_name,
        document_type=doc_type,
        file_size_bytes=total_size,
        scan_status=scan_status,
        ocr_required=ocr_required,
        extracted_char_count=len(extracted_text),
        page_count=page_count,
        text_preview=preview_text,
        findings_count=len(findings),
        findings_json=[f.model_dump() for f in findings],
        warnings_json=warnings,
        base64_analysis_json=b64_tel.model_dump() if b64_tel else None,
        risk_score=risk.risk_score,
        risk_level=risk.risk_level,
        risk_explanation=risk.explanation,
        relevant_policy=policy_summary,
        decision=final_decision,
        decision_reason=decision_reason,
        audit_event_uid=audit_row.event_uid if audit_row else None,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return _to_scan_response(row)


def _resolve_scan(db: Session, scan_id_or_uid: str) -> DocumentScan:
    row: Optional[DocumentScan] = None
    if scan_id_or_uid.isdigit():
        row = db.get(DocumentScan, int(scan_id_or_uid))
    if row is None:
        row = db.query(DocumentScan).filter(DocumentScan.scan_uid == scan_id_or_uid).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Document scan '{scan_id_or_uid}' not found.",
        )
    return row


def get_document_scan_detail(db: Session, scan_id_or_uid: str) -> DocumentScanResultResponse:
    return _to_scan_response(_resolve_scan(db, scan_id_or_uid))


def query_document_scan_history(
    db: Session,
    decision: Optional[str] = None,
    date_range: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 40,
    offset: int = 0,
) -> DocumentScanHistoryResponse:
    q = db.query(DocumentScan)
    if decision and decision.upper() != "ALL":
        q = q.filter(DocumentScan.decision == decision.upper())
    if search and search.strip():
        q = q.filter(DocumentScan.original_filename.ilike(f"%{search.strip()}%"))
    if date_range and date_range.lower() != "all":
        now = datetime.now(timezone.utc)
        delta_map = {
            "24h": timedelta(hours=24),
            "7d": timedelta(days=7),
            "30d": timedelta(days=30),
        }
        delta = delta_map.get(date_range.lower())
        if delta is not None:
            q = q.filter(DocumentScan.created_at >= now - delta)

    total = q.count()
    rows = q.order_by(desc(DocumentScan.created_at), desc(DocumentScan.id)).offset(offset).limit(limit).all()
    items = [_to_history_item(r) for r in rows]
    return DocumentScanHistoryResponse(
        total=total,
        count=len(items),
        limit=limit,
        offset=offset,
        scans=items,
    )


def export_scan_report(
    db: Session,
    scan_id_or_uid: str,
    fmt: str = "json",
) -> Tuple[str, str, str]:
    clean_fmt = fmt.strip().lower()
    if clean_fmt not in ("json", "csv"):
        raise HTTPException(status_code=422, detail="Export format must be 'json' or 'csv'.")

    row = _resolve_scan(db, scan_id_or_uid)
    report = {
        "scan_uid": row.scan_uid,
        "original_filename": row.original_filename,
        "document_type": row.document_type,
        "file_size_bytes": row.file_size_bytes,
        "scan_status": row.scan_status,
        "ocr_required": row.ocr_required,
        "extracted_char_count": row.extracted_char_count,
        "findings_count": row.findings_count,
        "findings": [
            {
                "rule_id": f.get("rule_id"),
                "category": f.get("category"),
                "severity": f.get("severity"),
                "explanation": f.get("explanation"),
                "matched_excerpt": (f.get("matched_text") or "")[:120],
            }
            for f in (row.findings_json or [])
            if isinstance(f, dict)
        ],
        "warnings": row.warnings_json or [],
        "risk_score": row.risk_score,
        "risk_level": row.risk_level,
        "risk_explanation": row.risk_explanation,
        "relevant_policy": row.relevant_policy,
        "decision": row.decision,
        "decision_reason": row.decision_reason,
        "audit_event_uid": row.audit_event_uid,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }

    if clean_fmt == "json":
        return json.dumps(report, indent=2), "application/json", f"gatewise_scan_{row.scan_uid}.json"

    output = io.StringIO()
    flat = {
        k: (json.dumps(v) if isinstance(v, (dict, list)) else v)
        for k, v in report.items()
    }
    writer = csv.DictWriter(output, fieldnames=list(flat.keys()))
    writer.writeheader()
    writer.writerow(flat)
    return output.getvalue(), "text/csv", f"gatewise_scan_{row.scan_uid}.csv"
