"""Log normalization for JSON, CSV, and RFC 3164/5424-style syslog entries."""
import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}

SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?"
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[\d:\.]+(?:Z|[+-]\d{2}:\d{2})?)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[\w\-/\.\[\]]+):\s*(?P<msg>.*)$"
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
USER_RE = re.compile(
    r"(?:failed password for (?:invalid user )?|accepted password for |user(?:name)?[=\s]+for\s+|user(?:name)?[=\s]+|account[=\s]+)(?P<user>[A-Za-z0-9._-]+)",
    re.IGNORECASE,
)


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value.strip():
        raw = value.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
        for fmt in ("%b %d %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(raw, fmt)
                if dt.year == 1900:
                    dt = dt.replace(year=datetime.now(timezone.utc).year)
                return dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return datetime.now(timezone.utc)


def _normalize_severity(val: Any, msg: str = "", outcome: str = "") -> str:
    if isinstance(val, str):
        v = val.strip().lower()
        if v in VALID_SEVERITIES:
            return v
        if v in {"crit", "emergency", "alert", "fatal"}:
            return "critical"
        if v in {"err", "error", "severe"}:
            return "high"
        if v in {"warn", "warning", "notice"}:
            return "medium"
        if v in {"informational", "debug"}:
            return "info"
    text = f"{msg} {outcome}".lower()
    if any(k in text for k in ("ransom", "malware", "compromise", "rootkit", "exfil")):
        return "critical"
    if any(k in text for k in ("failed", "denied", "unauthorized", "brute", "blocked")):
        return "high"
    if any(k in text for k in ("warning", "anomaly", "sudo", "privilege")):
        return "medium"
    return "info"


def _infer_action_and_outcome(raw_action: Optional[str], raw_outcome: Optional[str], msg: str) -> Tuple[str, str]:
    text = msg.lower()
    action = (raw_action or "").strip().lower()
    outcome = (raw_outcome or "").strip().lower()
    if not action:
        if any(k in text for k in ("failed password", "login failed", "authentication failure", "invalid user")):
            action = "login_failed"
        elif any(k in text for k in ("accepted password", "login success", "session opened")):
            action = "login_success"
        elif "sudo" in text or "privilege" in text:
            action = "privilege_escalation"
        elif "blocked" in text or "deny" in text or "drop" in text:
            action = "firewall_block"
        elif "malware" in text or "quarantine" in text:
            action = "malware_alert"
        elif "port scan" in text or "sweep" in text:
            action = "network_scan"
        else:
            action = "event_recorded"
    if not outcome:
        if any(k in text for k in ("fail", "invalid", "error", "denied")):
            outcome = "failure"
        elif any(k in text for k in ("block", "drop", "quarantine")):
            outcome = "blocked"
        elif any(k in text for k in ("success", "accepted", "opened", "allow")):
            outcome = "success"
        else:
            outcome = "info"
    return action[:64], outcome[:32]


def _infer_category(raw_cat: Optional[str], action: str, msg: str) -> str:
    if raw_cat and raw_cat.strip():
        return raw_cat.strip().lower()[:64]
    text = f"{action} {msg}".lower()
    if any(k in text for k in ("login", "auth", "ssh", "password", "mfa")):
        return "authentication"
    if any(k in text for k in ("sudo", "privilege", "role", "iam", "admin")):
        return "iam"
    if any(k in text for k in ("firewall", "scan", "dns", "tcp", "udp", "ip")):
        return "network"
    if any(k in text for k in ("malware", "edr", "process", "file", "hash")):
        return "endpoint"
    if any(k in text for k in ("policy", "compliance", "config")):
        return "policy"
    return "general"


def normalize_json_event(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    msg = str(raw.get("message") or raw.get("msg") or raw.get("event") or "").strip()
    if not msg:
        msg = json.dumps(raw)[:500]
    action, outcome = _infer_action_and_outcome(raw.get("action"), raw.get("outcome"), msg)
    severity = _normalize_severity(raw.get("severity") or raw.get("level"), msg, outcome)
    category = _infer_category(raw.get("category"), action, msg)
    ips = IP_RE.findall(msg)
    src_ip = raw.get("src_ip") or raw.get("source_ip") or (ips[0] if ips else None)
    dst_ip = raw.get("dst_ip") or raw.get("dest_ip") or (ips[1] if len(ips) > 1 else None)
    username = raw.get("username") or raw.get("user")
    if not username:
        m_user = USER_RE.search(msg)
        if m_user:
            username = m_user.group("user")
    return {
        "timestamp": _parse_timestamp(raw.get("timestamp") or raw.get("time") or raw.get("@timestamp")),
        "source": str(raw.get("source") or "json-api")[:64],
        "source_format": "json",
        "host": str(raw.get("host") or raw.get("hostname") or "unknown")[:128],
        "username": str(username)[:128] if username else None,
        "src_ip": str(src_ip)[:64] if src_ip else None,
        "dst_ip": str(dst_ip)[:64] if dst_ip else None,
        "action": action,
        "outcome": outcome,
        "severity": severity,
        "category": category,
        "message": msg[:2000],
        "raw_data": json.dumps(raw, default=str)[:4000],
    }


def normalize_csv_events(content: str, default_source: str = "csv-upload") -> Tuple[List[Dict[str, Any]], int]:
    reader = csv.DictReader(io.StringIO(content.strip()))
    normalized: List[Dict[str, Any]] = []
    skipped = 0
    for row in reader:
        if not row or not any(str(v or "").strip() for v in row.values()):
            skipped += 1
            continue
        clean = {k.strip().lower(): v.strip() if isinstance(v, str) else v for k, v in row.items() if k}
        clean.setdefault("source", default_source)
        ev = normalize_json_event(clean)
        if ev:
            ev["source_format"] = "csv"
            normalized.append(ev)
        else:
            skipped += 1
    return normalized, skipped


def normalize_syslog_lines(content: str, default_source: str = "syslog-local") -> Tuple[List[Dict[str, Any]], int]:
    normalized: List[Dict[str, Any]] = []
    skipped = 0
    for line in content.splitlines():
        raw_line = line.strip()
        if not raw_line:
            skipped += 1
            continue
        m = SYSLOG_RE.match(raw_line)
        if m:
            pri_val = m.group("pri")
            sev_hint = None
            if pri_val is not None:
                syslog_sev = int(pri_val) % 8
                sev_map = {0: "critical", 1: "critical", 2: "critical", 3: "high", 4: "medium", 5: "medium", 6: "info", 7: "info"}
                sev_hint = sev_map.get(syslog_sev, "info")
            msg = m.group("msg")
            ev = normalize_json_event({
                "timestamp": m.group("ts"),
                "host": m.group("host"),
                "source": m.group("proc").split("[")[0] or default_source,
                "severity": sev_hint,
                "message": msg,
            })
        else:
            ev = normalize_json_event({"source": default_source, "message": raw_line})
        if ev:
            ev["source_format"] = "syslog"
            ev["raw_data"] = json.dumps({"syslog": raw_line})[:4000]
            normalized.append(ev)
        else:
            skipped += 1
    return normalized, skipped
