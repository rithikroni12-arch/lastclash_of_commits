from datetime import datetime, timezone
import uuid

from sqlalchemy import Column, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship

from app.database import Base


def generate_event_uid() -> str:
    return f"evt_{uuid.uuid4().hex[:16]}"


class AuditLog(Base):
    """Append-only centralized audit trail for all GATEWISE activities."""

    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    event_uid = Column(
        String(64),
        unique=True,
        nullable=True,
        index=True,
        default=generate_event_uid,
    )
    request_id = Column(String(64), nullable=True, index=True)
    action_id = Column(
        Integer,
        ForeignKey("tool_actions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    approval_id = Column(
        Integer,
        ForeignKey("approvals.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    conversation_id = Column(
        Integer,
        ForeignKey("conversations.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    event_type = Column(String(64), nullable=False, index=True)
    event_category = Column(String(32), nullable=False, default="SECURITY", index=True)
    severity = Column(String(20), nullable=False, default="INFO", index=True)
    source = Column(String(64), nullable=True, index=True)
    tool_name = Column(String(120), nullable=True, index=True)
    resource = Column(String(512), nullable=True)
    risk_score = Column(Integer, nullable=True)
    decision = Column(String(24), nullable=False, default="NOT_APPLICABLE", index=True)
    risk_level = Column(String(20), nullable=False, default="INFO", index=True)
    details = Column(Text, nullable=True)
    execution_status = Column(String(24), nullable=False, default="NOT_EXECUTED")
    metadata_json = Column(JSON, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )

    action = relationship("ToolAction", back_populates="audit_logs")
    user = relationship("User", back_populates="audit_logs")
