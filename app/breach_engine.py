"""Breach Detection Engine: access logging, rule-based + z-score anomaly checks,
plain-language per-user alerts, and structured regulator incident report drafts.
Guidance only, not legal advice.
"""

import json
import math
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from app.config import (
    BULK_READ_THRESHOLD_PER_MIN,
    BUSINESS_HOURS_END_UTC,
    BUSINESS_HOURS_START_UTC,
    GUIDANCE_LABEL,
    LARGE_EXPORT_THRESHOLD_ROWS,
    ZSCORE_ANOMALY_THRESHOLD,
)

FIELD_CATEGORIES = {
    "name": "identity",
    "email": "contact",
    "phone": "contact",
    "address": "location",
    "location": "location",
    "location_ping": "location",
    "device_fingerprint": "telemetry",
    "marketing_segments": "behavioral",
}


def record_and_evaluate_access(
    conn: sqlite3.Connection,
    actor: str,
    endpoint: str,
    method: str,
    user_ids: list[str],
    fields: list[str],
    row_count: int,
    is_export: bool = False,
    simulated_hour_utc: int | None = None,
) -> dict[str, Any]:
    """Record an access event and evaluate breach detection rules."""
    now = datetime.now(timezone.utc)
    if simulated_hour_utc is not None:
        now = now.replace(hour=simulated_hour_utc % 24, minute=15, second=0)
    now_iso = now.isoformat()

    # Compute historical z-score BEFORE inserting the current event
    hist_rows = conn.execute(
        "SELECT row_count FROM access_logs ORDER BY id DESC LIMIT 100"
    ).fetchall()
    hist_counts = [float(r["row_count"]) for r in hist_rows]
    zscore_value: float | None = None
    zscore_triggered = False
    if len(hist_counts) >= 5:
        mean = sum(hist_counts) / len(hist_counts)
        variance = sum((x - mean) ** 2 for x in hist_counts) / len(hist_counts)
        std = math.sqrt(variance)
        if std > 0:
            zscore_value = (row_count - mean) / std
            if zscore_value >= ZSCORE_ANOMALY_THRESHOLD:
                zscore_triggered = True

    conn.execute(
        """
        INSERT INTO access_logs (
            actor, endpoint, method, user_ids_json, fields_json, row_count, is_export, timestamp
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            actor,
            endpoint,
            method,
            json.dumps(user_ids),
            json.dumps(fields),
            row_count,
            1 if is_export else 0,
            now_iso,
        ),
    )
    conn.commit()

    triggered_rules: list[str] = []

    # Rule 1: Bulk reads (> N distinct users in the last 60 seconds by this actor)
    window_start = (now - timedelta(seconds=60)).isoformat()
    recent_rows = conn.execute(
        """
        SELECT user_ids_json, fields_json
        FROM access_logs
        WHERE actor = ? AND timestamp >= ?
        """,
        (actor, window_start),
    ).fetchall()
    distinct_users: set[str] = set(user_ids)
    combined_fields: set[str] = set(fields)
    for r in recent_rows:
        distinct_users.update(json.loads(r["user_ids_json"]))
        combined_fields.update(json.loads(r["fields_json"]))

    if len(distinct_users) > BULK_READ_THRESHOLD_PER_MIN:
        triggered_rules.append(
            f"bulk_read (> {BULK_READ_THRESHOLD_PER_MIN} distinct users/min; observed {len(distinct_users)})"
        )

    # Rule 2: Large export
    if is_export and row_count >= LARGE_EXPORT_THRESHOLD_ROWS:
        triggered_rules.append(
            f"large_export (>= {LARGE_EXPORT_THRESHOLD_ROWS} rows; observed {row_count})"
        )

    # Rule 3: Off-hours access
    hour = now.hour
    if hour < BUSINESS_HOURS_START_UTC or hour >= BUSINESS_HOURS_END_UTC:
        triggered_rules.append(
            f"off_hours_access (hour={hour:02d}:00 UTC outside {BUSINESS_HOURS_START_UTC:02d}:00-{BUSINESS_HOURS_END_UTC:02d}:00 UTC)"
        )

    # Rule 4: Z-score anomaly
    if zscore_triggered and zscore_value is not None:
        triggered_rules.append(
            f"zscore_volume_anomaly (z={zscore_value:.2f} >= {ZSCORE_ANOMALY_THRESHOLD})"
        )

    incident = None
    if triggered_rules and len(distinct_users) > 0:
        affected_list = sorted(distinct_users)
        exposed_fields_list = sorted(combined_fields)
        incident = _create_incident(
            conn=conn,
            detected_at=now_iso,
            actor=actor,
            triggered_rules=triggered_rules,
            affected_users=affected_list,
            exposed_fields=exposed_fields_list,
            endpoint=endpoint,
        )

    return {
        "guidance_notice": GUIDANCE_LABEL,
        "triggered_rules": triggered_rules,
        "incident": incident,
    }


def _create_incident(
    conn: sqlite3.Connection,
    detected_at: str,
    actor: str,
    triggered_rules: list[str],
    affected_users: list[str],
    exposed_fields: list[str],
    endpoint: str,
) -> dict[str, Any]:
    """Persist a breach incident with per-user plain-language alerts and regulator JSON draft."""
    incident_id = f"inc_{uuid.uuid4().hex[:10]}"
    severity = "high" if len(triggered_rules) >= 2 or len(affected_users) >= 10 else "medium"
    rule_summary = "; ".join(triggered_rules)

    # Plain-language alert per affected user
    user_alerts = []
    field_list_str = ", ".join(exposed_fields) if exposed_fields else "account metadata"
    for uid in affected_users:
        user_alerts.append(
            {
                "user_id": uid,
                "guidance_notice": GUIDANCE_LABEL,
                "message": (
                    f"Security Notice for {uid}: Unusual access to your {field_list_str} "
                    f"was detected at {detected_at} (actor: {actor}). "
                    f"We have logged this event and initiated a review. "
                    f"Please watch for unexpected messages and consider updating your consent preferences."
                ),
            }
        )

    categories = sorted({FIELD_CATEGORIES.get(f, "general") for f in exposed_fields})
    regulator_report = {
        "guidance_notice": GUIDANCE_LABEL,
        "report_status": "DRAFT_FOR_LEGAL_AND_DPO_REVIEW",
        "incident_id": incident_id,
        "detection_time": detected_at,
        "nature_of_incident": f"Anomalous data access on {endpoint} triggered: {rule_summary}",
        "actor_identifier": actor,
        "affected_count": len(affected_users),
        "affected_user_ids": affected_users,
        "exposed_fields": exposed_fields,
        "field_categories": categories,
        "likely_consequences": (
            "Potential unauthorized exposure of "
            + ", ".join(categories)
            + " attributes; risk of unsolicited contact or profiling if data left the environment."
        ),
        "measures_taken": [
            "Automated middleware access log captured actor, endpoint, user IDs, and fields.",
            "Incident flagged for immediate security triage and credential review.",
            "Plain-language user notification drafts generated for affected individuals.",
        ],
    }

    conn.execute(
        """
        INSERT INTO breach_incidents (
            incident_id, detected_at, rule_triggered, severity, actor,
            affected_users_json, exposed_fields_json, user_alerts_json, regulator_report_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            incident_id,
            detected_at,
            rule_summary,
            severity,
            actor,
            json.dumps(affected_users),
            json.dumps(exposed_fields),
            json.dumps(user_alerts),
            json.dumps(regulator_report),
        ),
    )
    conn.commit()

    return {
        "guidance_notice": GUIDANCE_LABEL,
        "incident_id": incident_id,
        "detected_at": detected_at,
        "rule_triggered": rule_summary,
        "severity": severity,
        "actor": actor,
        "affected_users": affected_users,
        "exposed_fields": exposed_fields,
        "user_alerts": user_alerts,
        "regulator_report": regulator_report,
    }


def list_incidents(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return all recorded breach incidents (newest first)."""
    rows = conn.execute(
        "SELECT * FROM breach_incidents ORDER BY detected_at DESC"
    ).fetchall()
    result = []
    for r in rows:
        result.append(
            {
                "guidance_notice": GUIDANCE_LABEL,
                "incident_id": r["incident_id"],
                "detected_at": r["detected_at"],
                "rule_triggered": r["rule_triggered"],
                "severity": r["severity"],
                "actor": r["actor"],
                "affected_users": json.loads(r["affected_users_json"]),
                "exposed_fields": json.loads(r["exposed_fields_json"]),
                "user_alerts": json.loads(r["user_alerts_json"]),
                "regulator_report": json.loads(r["regulator_report_json"]),
            }
        )
    return result


def list_access_logs(conn: sqlite3.Connection, limit: int = 30) -> list[dict[str, Any]]:
    """Return recent middleware access logs."""
    rows = conn.execute(
        "SELECT * FROM access_logs ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [
        {
            "id": r["id"],
            "actor": r["actor"],
            "endpoint": r["endpoint"],
            "method": r["method"],
            "user_ids": json.loads(r["user_ids_json"]),
            "fields": json.loads(r["fields_json"]),
            "row_count": r["row_count"],
            "is_export": bool(r["is_export"]),
            "timestamp": r["timestamp"],
        }
        for r in rows
    ]
