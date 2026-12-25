"""SentinelForge — Lightweight Defensive SIEM FastAPI Application."""
import json
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, Response as FastAPIResponse
from sqlalchemy import desc, or_
from sqlalchemy.orm import Session, joinedload

from app.cache import cache_clear_prefix, cache_get, cache_set
from app.config import get_settings
from app.correlation import run_correlation
from app.database import Base, SessionLocal, engine, get_db
from app.models import Alert, AuditLog, CorrelationRule, InvestigationNote, SecurityEvent, User
from app.normalizer import normalize_csv_events, normalize_json_event, normalize_syslog_lines
from app.reports import alerts_to_csv, build_executive_pdf, events_to_csv
from app.schemas import (
    AlertOut,
    AlertUpdate,
    AuditOut,
    EventListResponse,
    EventOut,
    IngestResponse,
    JsonIngestRequest,
    LoginRequest,
    NoteCreate,
    NoteOut,
    RuleCreate,
    RuleOut,
    TextIngestRequest,
    TokenResponse,
    UserOut,
)
from app.security import (
    create_access_token,
    get_current_user,
    record_audit,
    require_roles,
    verify_password,
)
from app.seed import seed_database

settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    if settings.seed_demo_data:
        db = SessionLocal()
        try:
            seed_database(db)
        finally:
            db.close()
    yield


app = FastAPI(
    title="SentinelForge API",
    description="Lightweight defensive SIEM platform for structured log ingestion, normalization, correlation, and incident investigation.",
    version=settings.app_version,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.parsed_cors_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-XSS-Protection"] = "0"
    return response


@app.get("/api/health", tags=["system"])
def health_check():
    return {
        "status": "healthy",
        "service": settings.app_name,
        "version": settings.app_version,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ---------- Auth ----------

@app.post("/api/auth/login", response_model=TokenResponse, tags=["auth"])
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email, User.is_active.is_(True)).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    token = create_access_token(user.id, user.email, user.role)
    record_audit(db, user.email, "login", "auth", f"User authenticated with role={user.role}")
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@app.get("/api/auth/me", response_model=UserOut, tags=["auth"])
def me(user: User = Depends(get_current_user)):
    return user


# ---------- Ingestion ----------

def _persist_and_correlate(db: Session, normalized_items: List[dict], actor: str, fmt: str) -> IngestResponse:
    created: List[SecurityEvent] = []
    for item in normalized_items:
        ev = SecurityEvent(**item)
        db.add(ev)
        created.append(ev)
    db.commit()
    for ev in created:
        db.refresh(ev)
    alerts = run_correlation(db, created)
    cache_clear_prefix("analytics:")
    record_audit(db, actor, "ingest", fmt, f"Ingested {len(created)} events, triggered {len(alerts)} alerts")
    return IngestResponse(ingested=len(created), skipped=0, alerts_triggered=len(alerts), format=fmt)


@app.post("/api/ingest/json", response_model=IngestResponse, tags=["ingestion"])
def ingest_json(
    payload: JsonIngestRequest,
    user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    items = []
    skipped = 0
    for raw in payload.events:
        norm = normalize_json_event(raw)
        if norm:
            items.append(norm)
        else:
            skipped += 1
    res = _persist_and_correlate(db, items, user.email, "json")
    res.skipped = skipped
    return res


@app.post("/api/ingest/csv", response_model=IngestResponse, tags=["ingestion"])
def ingest_csv(
    payload: TextIngestRequest,
    user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    if len(payload.content.encode("utf-8")) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail="CSV payload exceeds size limit")
    items, skipped = normalize_csv_events(payload.content, default_source=payload.source or "csv-upload")
    if not items:
        raise HTTPException(status_code=400, detail="No valid CSV log rows found")
    res = _persist_and_correlate(db, items, user.email, "csv")
    res.skipped = skipped
    return res


@app.post("/api/ingest/syslog", response_model=IngestResponse, tags=["ingestion"])
def ingest_syslog(
    payload: TextIngestRequest,
    user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    if len(payload.content.encode("utf-8")) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail="Syslog payload exceeds size limit")
    items, skipped = normalize_syslog_lines(payload.content, default_source=payload.source or "syslog-local")
    if not items:
        raise HTTPException(status_code=400, detail="No valid syslog lines found")
    res = _persist_and_correlate(db, items, user.email, "syslog")
    res.skipped = skipped
    return res


# ---------- Events & Search ----------

@app.get("/api/events", response_model=EventListResponse, tags=["events"])
def list_events(
    q: Optional[str] = Query(default=None, max_length=200),
    severity: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityEvent)
    if severity:
        query = query.filter(SecurityEvent.severity == severity.lower())
    if category:
        query = query.filter(SecurityEvent.category == category.lower())
    if source:
        query = query.filter(SecurityEvent.source == source)
    if q:
        like = f"%{q.strip()}%"
        query = query.filter(
            or_(
                SecurityEvent.message.ilike(like),
                SecurityEvent.host.ilike(like),
                SecurityEvent.src_ip.ilike(like),
                SecurityEvent.username.ilike(like),
                SecurityEvent.action.ilike(like),
            )
        )
    total = query.count()
    items = (
        query.order_by(desc(SecurityEvent.timestamp), desc(SecurityEvent.id))
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return EventListResponse(items=items, total=total, page=page, page_size=page_size)


@app.get("/api/timeline", response_model=List[EventOut], tags=["events"])
def get_timeline(
    limit: int = Query(default=50, ge=1, le=200),
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return (
        db.query(SecurityEvent)
        .order_by(desc(SecurityEvent.timestamp), desc(SecurityEvent.id))
        .limit(limit)
        .all()
    )


# ---------- Rules ----------

@app.get("/api/rules", response_model=List[RuleOut], tags=["rules"])
def list_rules(_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.query(CorrelationRule).order_by(CorrelationRule.rule_id).all()


@app.post("/api/rules", response_model=RuleOut, status_code=201, tags=["rules"])
def create_rule(
    payload: RuleCreate,
    user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    if db.query(CorrelationRule).filter(CorrelationRule.rule_id == payload.rule_id).first():
        raise HTTPException(status_code=409, detail="Rule ID already exists")
    rule = CorrelationRule(**payload.model_dump())
    db.add(rule)
    db.commit()
    db.refresh(rule)
    cache_clear_prefix("analytics:")
    record_audit(db, user.email, "create_rule", rule.rule_id, rule.name)
    return rule


@app.patch("/api/rules/{rule_db_id}/toggle", response_model=RuleOut, tags=["rules"])
def toggle_rule(
    rule_db_id: int,
    user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    rule = db.query(CorrelationRule).filter(CorrelationRule.id == rule_db_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule.enabled = not rule.enabled
    db.commit()
    db.refresh(rule)
    cache_clear_prefix("analytics:")
    record_audit(db, user.email, "toggle_rule", rule.rule_id, f"enabled={rule.enabled}")
    return rule


# ---------- Alerts & Investigation ----------

@app.get("/api/alerts", response_model=List[AlertOut], tags=["alerts"])
def list_alerts(
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Alert).options(joinedload(Alert.notes))
    if status:
        q = q.filter(Alert.status == status.lower())
    if severity:
        q = q.filter(Alert.severity == severity.lower())
    return q.order_by(desc(Alert.created_at), desc(Alert.id)).all()


@app.patch("/api/alerts/{alert_id}", response_model=AlertOut, tags=["alerts"])
def update_alert(
    alert_id: int,
    payload: AlertUpdate,
    user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    alert = db.query(Alert).options(joinedload(Alert.notes)).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    if payload.status:
        alert.status = payload.status
        now = datetime.now(timezone.utc)
        if payload.status == "investigating" and not alert.acknowledged_at:
            alert.acknowledged_at = now
        if payload.status in {"resolved", "false_positive"}:
            alert.resolved_at = now
    if payload.assigned_to is not None:
        alert.assigned_to = payload.assigned_to or None
    if payload.severity:
        alert.severity = payload.severity
    db.commit()
    db.refresh(alert)
    cache_clear_prefix("analytics:")
    record_audit(db, user.email, "update_alert", f"alert:{alert_id}", f"status={alert.status}")
    return alert


@app.post("/api/alerts/{alert_id}/notes", response_model=NoteOut, status_code=201, tags=["alerts"])
def add_note(
    alert_id: int,
    payload: NoteCreate,
    user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    note = InvestigationNote(alert_id=alert_id, author_email=user.email, content=payload.content.strip())
    db.add(note)
    db.commit()
    db.refresh(note)
    record_audit(db, user.email, "add_note", f"alert:{alert_id}", f"note_id={note.id}")
    return note


# ---------- Analytics ----------

def _compute_summary(db: Session) -> dict:
    cached = cache_get("analytics:summary")
    if cached:
        return cached
    events = db.query(SecurityEvent).all()
    alerts = db.query(Alert).all()
    enabled_rules = db.query(CorrelationRule).filter(CorrelationRule.enabled.is_(True)).count()

    ev_sev = Counter(e.severity for e in events)
    ev_cat = Counter(e.category for e in events)
    ev_src = Counter(e.source for e in events)
    ev_host = Counter(e.host for e in events)
    al_sev = Counter(a.severity for a in alerts)
    al_status = Counter(a.status for a in alerts)

    # Trend buckets by date-hour (UTC)
    trend_counts = Counter()
    for e in events:
        ts = e.timestamp if e.timestamp.tzinfo else e.timestamp.replace(tzinfo=timezone.utc)
        trend_counts[ts.strftime("%m-%d %H:00")] += 1
    trend = [{"bucket": k, "events": trend_counts[k]} for k in sorted(trend_counts.keys())[-12:]]

    # MTTA / MTTR in minutes from recorded timestamps
    ack_deltas = []
    res_deltas = []
    for a in alerts:
        c = a.created_at if a.created_at.tzinfo else a.created_at.replace(tzinfo=timezone.utc)
        if a.acknowledged_at:
            ak = a.acknowledged_at if a.acknowledged_at.tzinfo else a.acknowledged_at.replace(tzinfo=timezone.utc)
            ack_deltas.append(max(0.0, (ak - c).total_seconds() / 60.0))
        if a.resolved_at:
            rs = a.resolved_at if a.resolved_at.tzinfo else a.resolved_at.replace(tzinfo=timezone.utc)
            res_deltas.append(max(0.0, (rs - c).total_seconds() / 60.0))

    summary = {
        "total_events": len(events),
        "total_alerts": len(alerts),
        "open_alerts": al_status.get("open", 0) + al_status.get("investigating", 0),
        "enabled_rules": enabled_rules,
        "events_by_severity": {s: ev_sev.get(s, 0) for s in ["critical", "high", "medium", "low", "info"]},
        "events_by_category": dict(ev_cat.most_common(8)),
        "alerts_by_severity": {s: al_sev.get(s, 0) for s in ["critical", "high", "medium", "low"]},
        "alerts_by_status": {s: al_status.get(s, 0) for s in ["open", "investigating", "resolved", "false_positive"]},
        "top_sources": [{"name": k, "count": v} for k, v in ev_src.most_common(6)],
        "top_hosts": [{"name": k, "count": v} for k, v in ev_host.most_common(6)],
        "ingestion_trend": trend,
        "mtta_minutes": round(sum(ack_deltas) / len(ack_deltas), 2) if ack_deltas else None,
        "mttr_minutes": round(sum(res_deltas) / len(res_deltas), 2) if res_deltas else None,
    }
    cache_set("analytics:summary", summary, ttl_seconds=15)
    return summary


@app.get("/api/analytics/summary", tags=["analytics"])
def analytics_summary(_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _compute_summary(db)


# ---------- Reports ----------

@app.get("/api/reports/events.csv", response_class=PlainTextResponse, tags=["reports"])
def report_events_csv(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    events = db.query(SecurityEvent).order_by(desc(SecurityEvent.timestamp)).limit(2000).all()
    record_audit(db, user.email, "export_csv", "events", f"rows={len(events)}")
    return PlainTextResponse(
        content=events_to_csv(events),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sentinelforge-events.csv"'},
    )


@app.get("/api/reports/alerts.csv", response_class=PlainTextResponse, tags=["reports"])
def report_alerts_csv(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alerts = db.query(Alert).order_by(desc(Alert.created_at)).all()
    record_audit(db, user.email, "export_csv", "alerts", f"rows={len(alerts)}")
    return PlainTextResponse(
        content=alerts_to_csv(alerts),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sentinelforge-alerts.csv"'},
    )


@app.get("/api/reports/executive.pdf", tags=["reports"])
def report_executive_pdf(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    summary = _compute_summary(db)
    alerts = db.query(Alert).order_by(desc(Alert.created_at)).limit(15).all()
    pdf_bytes = build_executive_pdf(summary, alerts)
    record_audit(db, user.email, "export_pdf", "executive_report", f"bytes={len(pdf_bytes)}")
    return FastAPIResponse(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="sentinelforge-executive-report.pdf"'},
    )


# ---------- Audit Log ----------

@app.get("/api/audit", response_model=List[AuditOut], tags=["audit"])
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    _user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    return db.query(AuditLog).order_by(desc(AuditLog.created_at), desc(AuditLog.id)).limit(limit).all()
