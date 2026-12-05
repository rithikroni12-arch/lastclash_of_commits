from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import relationship

from app.database import Base


class SecurityIncident(Base):
    __tablename__ = "security_incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_reference = Column(String(64), unique=True, nullable=False, index=True)
    correlation_key = Column(String(180), unique=True, nullable=False, index=True)
    title = Column(String(220), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(20), nullable=False, default="MEDIUM", index=True)  # LOW | MEDIUM | HIGH | CRITICAL
    status = Column(
        String(24),
        nullable=False,
        default="OPEN",
        index=True,
    )  # OPEN | INVESTIGATING | CONTAINED | RESOLVED | FALSE_POSITIVE
    analyst_notes = Column(Text, nullable=True)
    first_seen_at = Column(DateTime(timezone=True), nullable=False, index=True)
    last_seen_at = Column(DateTime(timezone=True), nullable=False, index=True)
    source_type = Column(String(48), nullable=False, default="SECURITY_PIPELINE", index=True)
    source_reference = Column(String(255), nullable=True)
    primary_session_id = Column(String(64), nullable=True, index=True)
    primary_request_id = Column(String(64), nullable=True, index=True)
    event_count = Column(Integer, nullable=False, default=0)
    final_decision = Column(String(32), nullable=False, default="NOT_APPLICABLE", index=True)
    evidence_summary_json = Column(JSON, nullable=False, default=dict)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    event_links = relationship(
        "IncidentEventLink",
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentEventLink.sequence_number",
    )


class IncidentEventLink(Base):
    __tablename__ = "incident_event_links"
    __table_args__ = (
        UniqueConstraint("incident_id", "audit_event_id", name="uq_incident_audit_event"),
    )

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(
        Integer,
        ForeignKey("security_incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    audit_event_id = Column(
        Integer,
        ForeignKey("audit_logs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    sequence_number = Column(Integer, nullable=False, default=1)
    stage_type = Column(String(32), nullable=False, default="DETECTION")
    relationship_type = Column(String(64), nullable=False, default="SHARED_REQUEST_ID")
    relationship_confidence = Column(String(20), nullable=False, default="CONFIRMED")  # CONFIRMED | INFERRED
    relationship_reason = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    incident = relationship("SecurityIncident", back_populates="event_links")
    audit_event = relationship("AuditLog")
