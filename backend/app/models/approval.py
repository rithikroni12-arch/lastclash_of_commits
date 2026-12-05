from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship

from app.database import Base


class Approval(Base):
    __tablename__ = "approvals"

    id = Column(Integer, primary_key=True, index=True)
    action_id = Column(
        Integer,
        ForeignKey("tool_actions.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )
    conversation_id = Column(
        Integer,
        ForeignKey("conversations.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    requested_by = Column(String(120), nullable=False)
    status = Column(String(24), nullable=False, default="PENDING", index=True)
    risk_level = Column(String(20), nullable=False, default="MEDIUM", index=True)
    reason = Column(Text, nullable=True)
    user_message = Column(Text, nullable=True)
    ai_explanation = Column(Text, nullable=True)
    reviewed_by = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    reviewer_comment = Column(Text, nullable=True)
    requested_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    executed_at = Column(DateTime(timezone=True), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    execution_result_json = Column(JSON, nullable=True)
    execution_error = Column(Text, nullable=True)
    payload_fingerprint = Column(String(64), nullable=True, index=True)

    action = relationship("ToolAction", back_populates="approval")
    reviewer = relationship(
        "User",
        back_populates="reviewed_approvals",
        foreign_keys=[reviewed_by],
    )
    conversation = relationship("Conversation")
