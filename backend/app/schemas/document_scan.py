from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field

from app.schemas.security import Base64TelemetryResponse


class DocumentFindingItem(BaseModel):
    rule_id: str
    category: str
    severity: str
    matched_text: str
    explanation: str
    start_idx: Optional[int] = None
    end_idx: Optional[int] = None


class DocumentScanResultResponse(BaseModel):
    id: int
    scan_uid: str
    original_filename: str
    document_type: str
    file_size_bytes: int
    scan_status: str  # COMPLETED | OCR_REQUIRED | EMPTY_DOCUMENT | ENCRYPTED_OR_PROTECTED
    ocr_required: bool
    extracted_char_count: int
    page_count: Optional[int] = None
    text_preview: str
    findings_count: int
    findings: List[DocumentFindingItem] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    risk_score: int
    risk_level: str
    risk_explanation: str
    relevant_policy: str
    decision: str  # ALLOW | APPROVAL_REQUIRED | BLOCK
    decision_reason: str
    audit_event_uid: Optional[str] = None
    max_file_size_bytes: int
    base64_analysis: Optional[Base64TelemetryResponse] = None
    created_at: datetime


class DocumentScanHistoryItem(BaseModel):
    id: int
    scan_uid: str
    original_filename: str
    document_type: str
    file_size_bytes: int
    scan_status: str
    ocr_required: bool
    findings_count: int
    risk_score: int
    risk_level: str
    decision: str
    audit_event_uid: Optional[str] = None
    created_at: datetime


class DocumentScanHistoryResponse(BaseModel):
    total: int
    count: int
    limit: int
    offset: int
    scans: List[DocumentScanHistoryItem]
