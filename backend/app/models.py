"""SQLAlchemy ORM models for SentinelForge."""
from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    Index,
)
from sqlalchemy.orm import relationship
from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    role = Column(String(32), nullable=False, default="analyst")  # admin, analyst, viewer
    password_hash = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    source = Column(String(64), nullable=False, index=True)
    source_format = Column(String(16), nullable=False, default="json")  # json, csv, syslog
    host = Column(String(128), nullable=False, default="unknown", index=True)
    username = Column(String(128), nullable=True, index=True)
    src_ip = Column(String(64), nullable=True, index=True)
    dst_ip = Column(String(64), nullable=True)
    action = Column(String(64), nullable=False, index=True)
    outcome = Column(String(32), nullable=False, default="unknown")  # success, failure, blocked, info
    severity = Column(String(16), nullable=False, default="low", index=True)  # critical, high, medium, low, info
    category = Column(String(64), nullable=False, default="general", index=True)
    message = Column(Text, nullable=False)
    raw_data = Column(Text, nullable=False, default="{}")
    ingested_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        Index("ix_events_sev_time", "severity", "timestamp"),
        Index("ix_events_cat_action", "category", "action"),
    )


class CorrelationRule(Base):
    __tablename__ = "correlation_rules"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(160), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(16), nullable=False, default="medium")
    category = Column(String(64), nullable=False, default="authentication")
    match_action = Column(String(64), nullable=True)
    match_outcome = Column(String(32), nullable=True)
    match_keyword = Column(String(128), nullable=True)
    group_by = Column(String(32), nullable=False, default="src_ip")  # src_ip, host, username, none
    threshold = Column(Integer, nullable=False, default=3)
    window_minutes = Column(Integer, nullable=False, default=15)
    enabled = Column(Boolean, default=True, nullable=False)
    mitre_technique = Column(String(32), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(String(64), nullable=False, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(16), nullable=False, index=True)  # critical, high, medium, low
    status = Column(String(24), nullable=False, default="open", index=True)  # open, investigating, resolved, false_positive
    category = Column(String(64), nullable=False, default="general")
    entity = Column(String(128), nullable=True)  # grouped host/ip/user
    event_count = Column(Integer, nullable=False, default=1)
    related_event_ids = Column(Text, nullable=False, default="[]")
    assigned_to = Column(String(120), nullable=True)
    mitre_technique = Column(String(32), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    notes = relationship("InvestigationNote", back_populates="alert", cascade="all, delete-orphan")


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    author_email = Column(String(255), nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    alert = relationship("Alert", back_populates="notes")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    actor_email = Column(String(255), nullable=False, index=True)
    action = Column(String(64), nullable=False, index=True)
    resource = Column(String(128), nullable=False)
    details = Column(Text, nullable=False, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
