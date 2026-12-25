"""CSV and pure-Python minimal PDF report generation."""
import csv
import io
from datetime import datetime, timezone
from typing import Iterable, List
from app.models import Alert, SecurityEvent


def events_to_csv(events: Iterable[SecurityEvent]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "id", "timestamp", "source", "format", "host", "username",
        "src_ip", "dst_ip", "action", "outcome", "severity", "category", "message",
    ])
    for ev in events:
        writer.writerow([
            ev.id,
            ev.timestamp.isoformat() if ev.timestamp else "",
            ev.source,
            ev.source_format,
            ev.host,
            ev.username or "",
            ev.src_ip or "",
            ev.dst_ip or "",
            ev.action,
            ev.outcome,
            ev.severity,
            ev.category,
            ev.message,
        ])
    return buf.getvalue()


def alerts_to_csv(alerts: Iterable[Alert]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "id", "rule_id", "title", "severity", "status", "category",
        "entity", "event_count", "assigned_to", "mitre_technique", "created_at", "resolved_at",
    ])
    for a in alerts:
        writer.writerow([
            a.id,
            a.rule_id,
            a.title,
            a.severity,
            a.status,
            a.category,
            a.entity or "",
            a.event_count,
            a.assigned_to or "",
            a.mitre_technique or "",
            a.created_at.isoformat() if a.created_at else "",
            a.resolved_at.isoformat() if a.resolved_at else "",
        ])
    return buf.getvalue()


def _pdf_escape(text: str) -> str:
    clean = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(text))
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_executive_pdf(summary: dict, top_alerts: List[Alert]) -> bytes:
    """Generate a valid single-page PDF executive summary without external binary dependencies."""
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "SentinelForge — Executive Security Report",
        f"Generated: {generated}",
        "-----------------------------------------------------------------------",
        f"Total Events Ingested : {summary.get('total_events', 0)}",
        f"Total Alerts Generated: {summary.get('total_alerts', 0)}",
        f"Open Alerts           : {summary.get('open_alerts', 0)}",
        f"Critical / High Alerts: {summary.get('alerts_by_severity', {}).get('critical', 0)} / {summary.get('alerts_by_severity', {}).get('high', 0)}",
        f"Enabled Rules         : {summary.get('enabled_rules', 0)}",
        "",
        "Events by Severity:",
    ]
    for sev, cnt in summary.get("events_by_severity", {}).items():
        lines.append(f"  - {sev.upper():<10}: {cnt}")
    lines.append("")
    lines.append("Recent / Priority Alerts:")
    if not top_alerts:
        lines.append("  (No alerts recorded)")
    else:
        for a in top_alerts[:12]:
            lines.append(f"  [{a.severity.upper()}] {a.title[:58]} | {a.status} | events={a.event_count}")

    stream_cmds = ["BT", "/F1 14 Tf", "40 760 Td", f"({_pdf_escape(lines[0])}) Tj", "/F1 10 Tf", "0 -18 Td"]
    for line in lines[1:]:
        stream_cmds.append(f"({_pdf_escape(line)}) Tj")
        stream_cmds.append("0 -14 Td")
    stream_cmds.append("ET")
    stream_bytes = "\n".join(stream_cmds).encode("latin-1", errors="replace")

    objects = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream_bytes)} >> stream\n".encode("ascii") + stream_bytes + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj\n",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)
    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    pdf.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(pdf)
