from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, Text

from app.database import Base


class DocumentScan(Base):
    __tablename__ = "document_scans"

    id = Column(Integer, primary_key=True, index=True)
    scan_uid = Column(String(64), unique=True, nullable=False, index=True)
    server_filename = Column(String(128), nullable=False)
    original_filename = Column(String(255), nullable=False, index=True)
    document_type = Column(String(16), nullable=False, index=True)  # TXT | PDF | DOCX
    file_size_bytes = Column(Integer, nullable=False)
    scan_status = Column(String(32), nullable=False, default="COMPLETED", index=True)
    ocr_required = Column(Boolean, nullable=False, default=False)
    extracted_char_count = Column(Integer, nullable=False, default=0)
    page_count = Column(Integer, nullable=True)
    text_preview = Column(Text, nullable=True)
    findings_count = Column(Integer, nullable=False, default=0)
    findings_json = Column(JSON, nullable=False, default=list)
    warnings_json = Column(JSON, nullable=False, default=list)
    base64_analysis_json = Column(JSON, nullable=True)
    risk_score = Column(Integer, nullable=False, default=0)
    risk_level = Column(String(20), nullable=False, default="LOW")
    risk_explanation = Column(Text, nullable=True)
    relevant_policy = Column(String(255), nullable=True)
    decision = Column(String(20), nullable=False, index=True)
    decision_reason = Column(Text, nullable=True)
    audit_event_uid = Column(String(64), nullable=True, index=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
