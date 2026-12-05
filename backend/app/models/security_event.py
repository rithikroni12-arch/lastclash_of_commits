from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship

from app.database import Base


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    action_id = Column(
        Integer,
        ForeignKey("tool_actions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    event_type = Column(String(64), nullable=False, index=True)
    severity = Column(String(20), nullable=False, default="MEDIUM", index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    detected_content = Column(JSON, nullable=True)
    detection_source = Column(String(64), nullable=False, default="GATEWISE_ENGINE")
    status = Column(String(32), nullable=False, default="OPEN", index=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )

    action = relationship("ToolAction", back_populates="security_events")
