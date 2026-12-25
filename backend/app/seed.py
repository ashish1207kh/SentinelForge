"""Idempotent synthetic demonstration data seeder for SentinelForge."""
import json
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session
from app.correlation import run_correlation
from app.models import Alert, CorrelationRule, InvestigationNote, SecurityEvent, User
from app.security import hash_password


DEFAULT_RULES = [
    {
        "rule_id": "SF-AUTH-001",
        "name": "Repeated Failed Logins",
        "description": "Triggers when repeated failed authentication attempts occur from the same source IP.",
        "severity": "high",
        "category": "authentication",
        "match_action": "login_failed",
        "match_outcome": "failure",
        "match_keyword": None,
        "group_by": "src_ip",
        "threshold": 3,
        "window_minutes": 30,
        "mitre_technique": "T1110",
    },
    {
        "rule_id": "SF-IAM-002",
        "name": "Privilege Escalation Signal",
        "description": "Detects sudo or privileged role elevation events requiring analyst review.",
        "severity": "medium",
        "category": "iam",
        "match_action": "privilege_escalation",
        "match_outcome": None,
        "match_keyword": None,
        "group_by": "username",
        "threshold": 1,
        "window_minutes": 60,
        "mitre_technique": "T1548",
    },
    {
        "rule_id": "SF-NET-003",
        "name": "Firewall Deny Burst",
        "description": "Detects repeated blocked network connections indicating potential scanning activity.",
        "severity": "medium",
        "category": "network",
        "match_action": "firewall_block",
        "match_outcome": "blocked",
        "match_keyword": None,
        "group_by": "src_ip",
        "threshold": 3,
        "window_minutes": 60,
        "mitre_technique": "T1046",
    },
    {
        "rule_id": "SF-EDR-004",
        "name": "Malware Detection Signal",
        "description": "Alerts immediately when an endpoint logs a malware quarantine or detection event.",
        "severity": "critical",
        "category": "endpoint",
        "match_action": "malware_alert",
        "match_outcome": None,
        "match_keyword": None,
        "group_by": "host",
        "threshold": 1,
        "window_minutes": 60,
        "mitre_technique": "T1204",
    },
]


def seed_database(db: Session) -> None:
    """Seed demo users, correlation rules, synthetic events, and initial alerts."""
    if db.query(User).count() == 0:
        users = [
            User(
                email="admin@sentinelforge.local",
                full_name="Ashish Nanda (Admin)",
                role="admin",
                password_hash=hash_password("Admin@Sentinel2026!"),
            ),
            User(
                email="analyst@sentinelforge.local",
                full_name="SOC Analyst",
                role="analyst",
                password_hash=hash_password("Analyst@Sentinel2026!"),
            ),
            User(
                email="viewer@sentinelforge.local",
                full_name="Security Auditor",
                role="viewer",
                password_hash=hash_password("Viewer@Sentinel2026!"),
            ),
        ]
        db.add_all(users)
        db.commit()

    if db.query(CorrelationRule).count() == 0:
        for r in DEFAULT_RULES:
            db.add(CorrelationRule(**r))
        db.commit()

    if db.query(SecurityEvent).count() == 0:
        now = datetime.now(timezone.utc)
        synthetic_events = [
            # Brute-force pattern from 198.51.100.42 (documentation IP)
            ("auth-gw-01", "ssh", "198.51.100.42", "10.0.1.10", "admin", "login_failed", "failure", "high", "authentication", "Failed password for admin from 198.51.100.42 port 51204 ssh2", 18),
            ("auth-gw-01", "ssh", "198.51.100.42", "10.0.1.10", "admin", "login_failed", "failure", "high", "authentication", "Failed password for admin from 198.51.100.42 port 51205 ssh2", 16),
            ("auth-gw-01", "ssh", "198.51.100.42", "10.0.1.10", "root", "login_failed", "failure", "high", "authentication", "Failed password for invalid user root from 198.51.100.42 port 51206 ssh2", 14),
            ("auth-gw-01", "ssh", "198.51.100.42", "10.0.1.10", "admin", "login_failed", "failure", "high", "authentication", "Failed password for admin from 198.51.100.42 port 51209 ssh2", 12),
            # Privilege escalation
            ("app-srv-02", "sudo", "10.0.2.15", None, "svc_deploy", "privilege_escalation", "success", "medium", "iam", "svc_deploy : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx", 32),
            # Firewall deny burst from 203.0.113.77 (documentation IP)
            ("fw-edge-01", "firewall", "203.0.113.77", "10.0.0.5", None, "firewall_block", "blocked", "medium", "network", "DENY TCP 203.0.113.77 -> 10.0.0.5:445 rule=EDGE-DROP", 40),
            ("fw-edge-01", "firewall", "203.0.113.77", "10.0.0.6", None, "firewall_block", "blocked", "medium", "network", "DENY TCP 203.0.113.77 -> 10.0.0.6:3389 rule=EDGE-DROP", 38),
            ("fw-edge-01", "firewall", "203.0.113.77", "10.0.0.7", None, "firewall_block", "blocked", "medium", "network", "DENY TCP 203.0.113.77 -> 10.0.0.7:22 rule=EDGE-DROP", 35),
            # Malware detection signal
            ("wkstn-fin-09", "edr", "10.0.4.22", None, "j.patel", "malware_alert", "blocked", "critical", "endpoint", "EDR quarantined suspicious unsigned archive sample invoice_demo.bin on wkstn-fin-09", 24),
        ]
        # Add normal background telemetry
        hosts = ["web-01", "web-02", "db-01", "api-01", "vpn-01", "proxy-01"]
        for i in range(25):
            h = hosts[i % len(hosts)]
            synthetic_events.append((
                h,
                "syslog-app" if i % 2 == 0 else "idp",
                f"10.0.{(i % 5) + 1}.{10 + i}",
                "10.0.10.2",
                f"user{(i % 6) + 1}",
                "login_success" if i % 3 == 0 else "event_recorded",
                "success" if i % 3 == 0 else "info",
                "info" if i % 4 != 0 else "low",
                "authentication" if i % 3 == 0 else "general",
                f"Synthetic baseline telemetry event #{i + 1} processed on {h}",
                10 + i * 25,
            ))

        created_events = []
        for host, src, src_ip, dst_ip, user, action, outcome, sev, cat, msg, mins_ago in synthetic_events:
            ev = SecurityEvent(
                timestamp=now - timedelta(minutes=mins_ago),
                source=src,
                source_format="json",
                host=host,
                username=user,
                src_ip=src_ip,
                dst_ip=dst_ip,
                action=action,
                outcome=outcome,
                severity=sev,
                category=cat,
                message=msg,
                raw_data=json.dumps({"synthetic": True, "host": host, "action": action, "message": msg}),
            )
            db.add(ev)
            created_events.append(ev)
        db.commit()
        for ev in created_events:
            db.refresh(ev)

        triggered = run_correlation(db, created_events)
        if triggered:
            first_alert = triggered[0]
            first_alert.status = "investigating"
            first_alert.assigned_to = "analyst@sentinelforge.local"
            first_alert.acknowledged_at = now - timedelta(minutes=5)
            db.add(InvestigationNote(
                alert_id=first_alert.id,
                author_email="analyst@sentinelforge.local",
                content="Triaging synthetic alert: correlating source IP against baseline auth logs.",
            ))
            db.commit()
