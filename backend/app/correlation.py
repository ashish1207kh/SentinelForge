"""Rule-based event correlation engine for SentinelForge."""
import json
from datetime import datetime, timedelta, timezone
from typing import List
from sqlalchemy.orm import Session
from app.models import Alert, CorrelationRule, SecurityEvent


def _event_matches_rule(event: SecurityEvent, rule: CorrelationRule) -> bool:
    if rule.match_action and event.action.lower() != rule.match_action.lower():
        return False
    if rule.match_outcome and event.outcome.lower() != rule.match_outcome.lower():
        return False
    if rule.match_keyword:
        kw = rule.match_keyword.lower()
        haystack = f"{event.message} {event.action} {event.category} {event.source}".lower()
        if kw not in haystack:
            return False
    return True


def _entity_key(event: SecurityEvent, group_by: str) -> str:
    if group_by == "src_ip":
        return event.src_ip or "unknown-ip"
    if group_by == "host":
        return event.host or "unknown-host"
    if group_by == "username":
        return event.username or "unknown-user"
    return "global"


def run_correlation(db: Session, new_events: List[SecurityEvent]) -> List[Alert]:
    """Evaluate all enabled correlation rules against newly ingested events."""
    if not new_events:
        return []

    rules = db.query(CorrelationRule).filter(CorrelationRule.enabled.is_(True)).all()
    created_alerts: List[Alert] = []

    for rule in rules:
        matching_new = [ev for ev in new_events if _event_matches_rule(ev, rule)]
        if not matching_new:
            continue

        grouped_entities = {_entity_key(ev, rule.group_by) for ev in matching_new}
        for entity in grouped_entities:
            latest_ts = max(
                ev.timestamp if ev.timestamp.tzinfo else ev.timestamp.replace(tzinfo=timezone.utc)
                for ev in matching_new
                if _entity_key(ev, rule.group_by) == entity
            )
            window_start = latest_ts - timedelta(minutes=rule.window_minutes)

            q = db.query(SecurityEvent).filter(SecurityEvent.timestamp >= window_start)
            if rule.group_by == "src_ip" and entity != "unknown-ip":
                q = q.filter(SecurityEvent.src_ip == entity)
            elif rule.group_by == "host" and entity != "unknown-host":
                q = q.filter(SecurityEvent.host == entity)
            elif rule.group_by == "username" and entity != "unknown-user":
                q = q.filter(SecurityEvent.username == entity)

            candidates = [ev for ev in q.all() if _event_matches_rule(ev, rule)]
            if len(candidates) < rule.threshold:
                continue

            # Deduplicate: avoid creating duplicate open alert for same rule+entity in window
            existing = (
                db.query(Alert)
                .filter(
                    Alert.rule_id == rule.rule_id,
                    Alert.entity == entity,
                    Alert.status.in_(["open", "investigating"]),
                )
                .first()
            )
            event_ids = sorted({ev.id for ev in candidates})
            if existing:
                existing.event_count = len(event_ids)
                existing.related_event_ids = json.dumps(event_ids[-100:])
                db.commit()
                continue

            alert = Alert(
                rule_id=rule.rule_id,
                title=f"{rule.name} ({entity})",
                description=(
                    f"{rule.description} Detected {len(event_ids)} matching events "
                    f"within {rule.window_minutes} minutes for {rule.group_by}={entity}."
                ),
                severity=rule.severity,
                status="open",
                category=rule.category,
                entity=entity,
                event_count=len(event_ids),
                related_event_ids=json.dumps(event_ids[-100:]),
                mitre_technique=rule.mitre_technique,
                created_at=datetime.now(timezone.utc),
            )
            db.add(alert)
            db.commit()
            db.refresh(alert)
            created_alerts.append(alert)

    return created_alerts
