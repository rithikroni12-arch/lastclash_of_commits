from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.database import Base


class Honeytoken(Base):
    __tablename__ = "honeytokens"

    id = Column(Integer, primary_key=True, index=True)
    token_uid = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(120), unique=True, nullable=False)
    category = Column(String(64), nullable=False, default="API_KEY")
    description = Column(Text, nullable=True)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    word_count = Column(Integer, nullable=False, default=1)
    masked_preview = Column(String(64), nullable=False)
    severity = Column(String(20), nullable=False, default="CRITICAL")
    status = Column(String(24), nullable=False, default="ACTIVE", index=True)  # ACTIVE | INACTIVE | REVOKED
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    revoked_at = Column(DateTime(timezone=True), nullable=True)

    placements = relationship(
        "HoneytokenPlacement",
        back_populates="token",
        cascade="all, delete-orphan",
    )
    incidents = relationship(
        "HoneytrapIncident",
        back_populates="token",
    )


class HoneytokenPlacement(Base):
    __tablename__ = "honeytoken_placements"

    id = Column(Integer, primary_key=True, index=True)
    token_id = Column(
        Integer,
        ForeignKey("honeytokens.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    mock_resource_id = Column(String(160), nullable=False, index=True)
    workspace_name = Column(String(64), nullable=False, default="GATEWISE Mock Workspace")
    placement_status = Column(String(24), nullable=False, default="ACTIVE", index=True)  # ACTIVE | REMOVED
    notes = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    removed_at = Column(DateTime(timezone=True), nullable=True)

    token = relationship("Honeytoken", back_populates="placements")


class HoneytrapIncident(Base):
    __tablename__ = "honeytrap_incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_uid = Column(String(64), unique=True, nullable=False, index=True)
    token_id = Column(
        Integer,
        ForeignKey("honeytokens.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    matched_token_uid = Column(String(64), nullable=False, index=True)
    matched_token_name = Column(String(120), nullable=False)
    incident_type = Column(String(48), nullable=False, index=True)  # HONEYTOKEN_EXPOSURE_ATTEMPT | HONEYTOKEN_DISCOVERED | REVOKED_TOKEN_ATTEMPT
    severity = Column(String(20), nullable=False, default="CRITICAL", index=True)
    source_resource = Column(String(255), nullable=True)
    attempted_tool = Column(String(120), nullable=False, index=True)
    destination = Column(String(255), nullable=True)
    session_id = Column(String(64), nullable=True, index=True)
    request_id = Column(String(64), nullable=True, index=True)
    action_id = Column(
        Integer,
        ForeignKey("tool_actions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    audit_event_uid = Column(String(64), nullable=True, index=True)
    decision = Column(String(20), nullable=False, default="BLOCK", index=True)
    explanation = Column(Text, nullable=False)
    investigation_status = Column(String(24), nullable=False, default="NEW", index=True)  # NEW | INVESTIGATING | RESOLVED
    investigation_notes = Column(Text, nullable=True)
    detected_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    token = relationship("Honeytoken", back_populates="incidents")
