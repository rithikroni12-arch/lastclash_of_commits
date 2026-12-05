from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship

from app.database import Base


class ToolAction(Base):
    __tablename__ = "tool_actions"

    id = Column(Integer, primary_key=True, index=True)
    request_id = Column(String(64), nullable=True, index=True)
    source = Column(String(64), nullable=True, default="api")
    agent_id = Column(
        Integer,
        ForeignKey("agents.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    tool_name = Column(String(120), nullable=False, index=True)
    action_type = Column(String(64), nullable=False, index=True)
    resource = Column(String(512), nullable=True)
    arguments_json = Column(JSON, nullable=False, default=dict)
    risk_score = Column(Float, nullable=False, default=0.0)
    risk_level = Column(String(20), nullable=False, default="LOW", index=True)
    decision = Column(String(20), nullable=False, default="ALLOW", index=True)
    execution_status = Column(
        String(24),
        nullable=False,
        default="NOT_EXECUTED",
        index=True,
    )
    decision_reason = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    agent = relationship("Agent", back_populates="tool_actions")
    approval = relationship("Approval", back_populates="action", uselist=False)
    audit_logs = relationship("AuditLog", back_populates="action")
    security_events = relationship("SecurityEvent", back_populates="action")
