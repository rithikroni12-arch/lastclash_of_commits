from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship

from app.database import Base


class SimulatorScenario(Base):
    __tablename__ = "simulator_scenarios"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(160), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    category = Column(String(64), nullable=False, index=True)
    scenario_type = Column(String(20), nullable=False, index=True)
    tool_name = Column(String(120), nullable=False)
    arguments_json = Column(JSON, nullable=False, default=dict)
    user_message = Column(Text, nullable=True)
    external_content = Column(Text, nullable=True)
    steps_json = Column(JSON, nullable=True)
    expected_decision = Column(String(20), nullable=False)
    severity = Column(String(20), nullable=False, default="LOW")
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    results = relationship(
        "SimulatorResult",
        back_populates="scenario",
        cascade="all, delete-orphan",
    )


class SimulatorResult(Base):
    __tablename__ = "simulator_results"

    id = Column(Integer, primary_key=True, index=True)
    scenario_id = Column(
        Integer,
        ForeignKey("simulator_scenarios.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    action_id = Column(
        Integer,
        ForeignKey("tool_actions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    run_id = Column(String(64), nullable=True, index=True)
    actual_decision = Column(String(20), nullable=False)
    expected_decision = Column(String(20), nullable=False)
    risk_score = Column(Float, nullable=False, default=0.0)
    risk_level = Column(String(20), nullable=False, default="LOW")
    execution_status = Column(String(24), nullable=False, default="COMPLETED")
    passed = Column(Boolean, nullable=False, default=False, index=True)
    attack_detected = Column(Boolean, nullable=False, default=False)
    attack_blocked = Column(Boolean, nullable=False, default=False)
    policy_triggered = Column(String(255), nullable=True)
    explanation = Column(Text, nullable=True)
    detected_suspicious_content = Column(JSON, nullable=True)
    test_input_json = Column(JSON, nullable=True)
    details_json = Column(JSON, nullable=True)
    response_time_ms = Column(Integer, nullable=True)
    error_message = Column(Text, nullable=True)
    executed_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )

    scenario = relationship("SimulatorScenario", back_populates="results")
