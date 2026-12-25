"""Pydantic v2 request and response schemas."""
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=255)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    timestamp: datetime
    source: str
    source_format: str
    host: str
    username: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    action: str
    outcome: str
    severity: str
    category: str
    message: str
    raw_data: str
    ingested_at: datetime


class EventListResponse(BaseModel):
    items: List[EventOut]
    total: int
    page: int
    page_size: int


class JsonIngestRequest(BaseModel):
    events: List[Dict[str, Any]] = Field(..., min_length=1, max_length=1000)


class TextIngestRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=2_000_000)
    source: Optional[str] = "local"


class IngestResponse(BaseModel):
    ingested: int
    skipped: int
    alerts_triggered: int
    format: str


class RuleCreate(BaseModel):
    rule_id: str = Field(..., min_length=2, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    name: str = Field(..., min_length=3, max_length=160)
    description: str = Field(..., min_length=3, max_length=1000)
    severity: str = Field(..., pattern=r"^(critical|high|medium|low)$")
    category: str = Field(default="authentication", max_length=64)
    match_action: Optional[str] = Field(default=None, max_length=64)
    match_outcome: Optional[str] = Field(default=None, max_length=32)
    match_keyword: Optional[str] = Field(default=None, max_length=128)
    group_by: str = Field(default="src_ip", pattern=r"^(src_ip|host|username|none)$")
    threshold: int = Field(default=3, ge=1, le=500)
    window_minutes: int = Field(default=15, ge=1, le=1440)
    mitre_technique: Optional[str] = Field(default=None, max_length=32)


class RuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    rule_id: str
    name: str
    description: str
    severity: str
    category: str
    match_action: Optional[str] = None
    match_outcome: Optional[str] = None
    match_keyword: Optional[str] = None
    group_by: str
    threshold: int
    window_minutes: int
    enabled: bool
    mitre_technique: Optional[str] = None
    created_at: datetime


class NoteCreate(BaseModel):
    content: str = Field(..., min_length=1, max_length=2000)


class NoteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    alert_id: int
    author_email: str
    content: str
    created_at: datetime


class AlertUpdate(BaseModel):
    status: Optional[str] = Field(default=None, pattern=r"^(open|investigating|resolved|false_positive)$")
    assigned_to: Optional[str] = Field(default=None, max_length=120)
    severity: Optional[str] = Field(default=None, pattern=r"^(critical|high|medium|low)$")


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    rule_id: str
    title: str
    description: str
    severity: str
    status: str
    category: str
    entity: Optional[str] = None
    event_count: int
    related_event_ids: str
    assigned_to: Optional[str] = None
    mitre_technique: Optional[str] = None
    created_at: datetime
    acknowledged_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None
    notes: List[NoteOut] = []


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    actor_email: str
    action: str
    resource: str
    details: str
    created_at: datetime
