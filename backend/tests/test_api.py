"""Integration tests for SentinelForge FastAPI endpoints, RBAC, correlation, and reports."""
import os
import tempfile
import pytest
from fastapi.testclient import TestClient

os.environ["DATABASE_URL"] = f"sqlite:///{tempfile.gettempdir()}/sentinelforge_test.db"
os.environ["SEED_DEMO_DATA"] = "true"

from app.database import Base, engine, SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.seed import seed_database  # noqa: E402


@pytest.fixture(scope="module")
def client():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    with TestClient(app) as c:
        yield c


def _login(client: TestClient, email: str, password: str) -> str:
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def test_health_and_security_headers(client: TestClient):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "healthy"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"


def test_auth_required(client: TestClient):
    assert client.get("/api/events").status_code == 401
    bad = client.post("/api/auth/login", json={"email": "admin@sentinelforge.local", "password": "wrong"})
    assert bad.status_code == 401


def test_rbac_viewer_cannot_ingest_or_modify(client: TestClient):
    token = _login(client, "viewer@sentinelforge.local", "Viewer@Sentinel2026!")
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/events", headers=headers).status_code == 200
    assert client.get("/api/analytics/summary", headers=headers).status_code == 200
    ingest = client.post("/api/ingest/json", headers=headers, json={"events": [{"message": "test"}]})
    assert ingest.status_code == 403
    audit = client.get("/api/audit", headers=headers)
    assert audit.status_code == 403


def test_ingest_json_triggers_correlation_alert(client: TestClient):
    token = _login(client, "analyst@sentinelforge.local", "Analyst@Sentinel2026!")
    headers = {"Authorization": f"Bearer {token}"}
    payload = {
        "events": [
            {"host": "bastion-01", "source": "ssh", "src_ip": "192.0.2.55", "username": "ops", "message": "Failed password for ops from 192.0.2.55"},
            {"host": "bastion-01", "source": "ssh", "src_ip": "192.0.2.55", "username": "ops", "message": "Failed password for ops from 192.0.2.55"},
            {"host": "bastion-01", "source": "ssh", "src_ip": "192.0.2.55", "username": "ops", "message": "Failed password for ops from 192.0.2.55"},
        ]
    }
    r = client.post("/api/ingest/json", headers=headers, json=payload)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["ingested"] == 3
    assert data["alerts_triggered"] >= 1


def test_ingest_csv_and_syslog(client: TestClient):
    token = _login(client, "admin@sentinelforge.local", "Admin@Sentinel2026!")
    headers = {"Authorization": f"Bearer {token}"}
    csv_r = client.post(
        "/api/ingest/csv",
        headers=headers,
        json={"content": "host,source,severity,message\napp-1,waf,high,Blocked suspicious payload from 192.0.2.9\n"},
    )
    assert csv_r.status_code == 200
    assert csv_r.json()["ingested"] == 1

    sys_r = client.post(
        "/api/ingest/syslog",
        headers=headers,
        json={"content": "<34>Dec 25 11:00:00 fw-1 kernel: firewall deny 192.0.2.10\n"},
    )
    assert sys_r.status_code == 200
    assert sys_r.json()["ingested"] == 1


def test_search_rules_alerts_notes_and_reports(client: TestClient):
    token = _login(client, "admin@sentinelforge.local", "Admin@Sentinel2026!")
    headers = {"Authorization": f"Bearer {token}"}

    # Search
    ev_r = client.get("/api/events?q=bastion-01&severity=high", headers=headers)
    assert ev_r.status_code == 200
    assert ev_r.json()["total"] >= 3

    # Create and toggle rule
    rule_r = client.post(
        "/api/rules",
        headers=headers,
        json={
            "rule_id": "SF-TEST-900",
            "name": "Test Custom Rule",
            "description": "Custom defensive test rule",
            "severity": "low",
            "category": "general",
            "match_keyword": "custom-test-signal",
            "group_by": "host",
            "threshold": 1,
            "window_minutes": 10,
        },
    )
    assert rule_r.status_code == 201
    rid = rule_r.json()["id"]
    tog = client.patch(f"/api/rules/{rid}/toggle", headers=headers)
    assert tog.status_code == 200
    assert tog.json()["enabled"] is False

    # Alert update & note
    alerts = client.get("/api/alerts", headers=headers).json()
    assert len(alerts) >= 1
    aid = alerts[0]["id"]
    upd = client.patch(f"/api/alerts/{aid}", headers=headers, json={"status": "resolved", "assigned_to": "admin@sentinelforge.local"})
    assert upd.status_code == 200
    assert upd.json()["status"] == "resolved"
    note = client.post(f"/api/alerts/{aid}/notes", headers=headers, json={"content": "Verified benign test activity."})
    assert note.status_code == 201

    # Reports (CSV & PDF)
    ev_csv = client.get("/api/reports/events.csv", headers=headers)
    assert ev_csv.status_code == 200
    assert "text/csv" in ev_csv.headers["content-type"]

    al_csv = client.get("/api/reports/alerts.csv", headers=headers)
    assert al_csv.status_code == 200

    pdf = client.get("/api/reports/executive.pdf", headers=headers)
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-1.4")

    # Audit log
    audit = client.get("/api/audit", headers=headers)
    assert audit.status_code == 200
    assert len(audit.json()) >= 1
