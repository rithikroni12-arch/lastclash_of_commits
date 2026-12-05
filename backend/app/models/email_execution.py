from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship

from app.database import Base


class EmailExecution(Base):
    __tablename__ = "email_executions"

    id = Column(Integer, primary_key=True, index=True)
    execution_uid = Column(String(64), unique=True, nullable=False, index=True)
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
    request_id = Column(String(64), nullable=True, index=True)
    provider_type = Column(String(32), nullable=False, default="NONE")
    sender_email = Column(String(255), nullable=True)
    original_recipient = Column(String(254), nullable=False, index=True)
    subject = Column(String(255), nullable=False)
    body_text = Column(Text, nullable=True)
    attachments_json = Column(JSON, nullable=False, default=list)
    metadata_json = Column(JSON, nullable=False, default=dict)
    payload_fingerprint = Column(String(64), nullable=False, index=True)
    security_decision = Column(String(24), nullable=False, default="BLOCK", index=True)
    approval_status = Column(String(24), nullable=False, default="PENDING", index=True)
    execution_status = Column(
        String(40),
        nullable=False,
        default="PENDING_APPROVAL",
        index=True,
    )  # PENDING_APPROVAL | APPROVED | REJECTED | EXECUTING | SENT | FAILED | DELIVERY_UNKNOWN | BLOCKED | EMAIL_PROVIDER_NOT_CONFIGURED
    provider_message_id = Column(String(255), nullable=True)
    failure_reason = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    approved_at = Column(DateTime(timezone=True), nullable=True)
    executed_at = Column(DateTime(timezone=True), nullable=True)

    action = relationship("ToolAction")
    approval = relationship("Approval")
    conversation = relationship("Conversation")
