"""Unit tests for SentinelForge log normalization."""
from app.normalizer import normalize_csv_events, normalize_json_event, normalize_syslog_lines


def test_normalize_json_infers_fields():
    ev = normalize_json_event({
        "host": "edge-01",
        "message": "Failed password for admin from 198.51.100.12 port 22 ssh2",
    })
    assert ev is not None
    assert ev["action"] == "login_failed"
    assert ev["outcome"] == "failure"
    assert ev["severity"] == "high"
    assert ev["category"] == "authentication"
    assert ev["src_ip"] == "198.51.100.12"
    assert ev["username"] == "admin"


def test_normalize_json_invalid_returns_none():
    assert normalize_json_event("not-a-dict") is None  # type: ignore[arg-type]


def test_normalize_csv_events():
    csv_data = (
        "timestamp,host,source,severity,message\n"
        "2026-01-10T12:00:00Z,web-01,nginx,warning,Denied request from 203.0.113.5\n"
        ",,, ,\n"
    )
    items, skipped = normalize_csv_events(csv_data)
    assert len(items) == 1
    assert skipped == 1
    assert items[0]["source_format"] == "csv"
    assert items[0]["severity"] == "medium"
    assert items[0]["src_ip"] == "203.0.113.5"


def test_normalize_syslog_rfc3164():
    syslog = "<34>Dec 25 10:15:30 auth-01 sshd[1234]: Failed password for root from 198.51.100.99 port 44112 ssh2\n"
    items, skipped = normalize_syslog_lines(syslog)
    assert len(items) == 1
    assert skipped == 0
    assert items[0]["source_format"] == "syslog"
    assert items[0]["host"] == "auth-01"
    assert items[0]["source"] == "sshd"
    assert items[0]["action"] == "login_failed"
    assert items[0]["src_ip"] == "198.51.100.99"


def test_normalize_syslog_unstructured_fallback():
    items, _ = normalize_syslog_lines("plain fallback line with malware detected")
    assert len(items) == 1
    assert items[0]["severity"] == "critical"
