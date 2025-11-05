from __future__ import annotations

from datetime import datetime

from flask import Blueprint, flash, jsonify, redirect, render_template, url_for

from ..models import count_login_events, count_mfa_challenges, get_recent_login_events
from ..services import auth as auth_service


dashboard_bp = Blueprint("dashboard", __name__)


def _risk_class(level: str) -> str:
    mapping = {
        "high": "bg-danger-subtle text-danger-emphasis",
        "medium": "bg-warning-subtle text-warning-emphasis",
        "low": "bg-success-subtle text-success-emphasis",
    }
    return mapping.get(level, mapping["low"])


def _serialize_event(event: dict) -> dict:
    timestamp = event.get("timestamp")
    timestamp_display = timestamp.strftime("%Y-%m-%d %H:%M UTC") if isinstance(timestamp, datetime) else "—"
    timestamp_iso = timestamp.isoformat() if isinstance(timestamp, datetime) else None

    geo = event.get("geo") or {}
    location_parts = [geo.get("city"), geo.get("country") or geo.get("region")]
    location_display = ", ".join(part for part in location_parts if part)
    if not location_display:
        location_display = "—"

    user_agent = event.get("user_agent") or ""
    user_agent_short = user_agent[:60] + ("…" if len(user_agent) > 60 else "")

    risk_level = event.get("risk_level", "low")

    return {
        "id": str(event.get("_id")) if event.get("_id") else None,
        "timestamp_iso": timestamp_iso,
        "timestamp_display": timestamp_display,
        "ip_address": event.get("ip_address") or "n/a",
        "device_fingerprint": event.get("device_fingerprint"),
        "user_agent": user_agent,
        "user_agent_short": user_agent_short,
        "location_display": location_display,
        "geo": {
            "city": geo.get("city"),
            "country": geo.get("country"),
            "region": geo.get("region"),
        },
        "risk_score": event.get("risk_score", 0),
        "risk_level": risk_level,
        "risk_class": _risk_class(risk_level),
        "success": bool(event.get("success")),
        "triggered_mfa": bool(event.get("triggered_mfa")),
        "reasons": event.get("reasons") or [],
        "reasons_display": ", ".join(event.get("reasons") or []) or "—",
    }


def _assemble_dashboard_data(user: dict) -> tuple[dict, dict]:
    recent_events = get_recent_login_events(user["_id"], limit=15)

    total_logins = count_login_events(user["_id"])
    successful_logins = count_login_events(user["_id"], success=True)
    failed_logins = total_logins - successful_logins
    mfa_challenges = count_mfa_challenges(user["_id"])

    stats = {
        "total_logins": total_logins,
        "successful_logins": successful_logins,
        "failed_logins": failed_logins,
        "mfa_challenges": mfa_challenges,
    }

    risk_breakdown = {
        "high": sum(1 for event in recent_events if event.get("risk_level") == "high"),
        "medium": sum(1 for event in recent_events if event.get("risk_level") == "medium"),
        "low": sum(1 for event in recent_events if event.get("risk_level") == "low"),
    }

    chart_points = [
        {
            "timestamp": event["timestamp"].isoformat(),
            "risk_score": event.get("risk_score", 0),
            "risk_level": event.get("risk_level", "low"),
        }
        for event in reversed(recent_events)
        if event.get("timestamp")
    ]

    server_data = {
        "recent_events": recent_events,
        "stats": stats,
        "risk_breakdown": risk_breakdown,
        "chart_points": chart_points,
    }

    api_data = {
        "stats": stats,
        "risk_breakdown": risk_breakdown,
        "chart_points": chart_points,
        "recent_events": [_serialize_event(event) for event in recent_events],
        "last_refreshed": datetime.utcnow().isoformat(),
    }

    return server_data, api_data


@dashboard_bp.route("/dashboard")
def overview():
    user = auth_service.get_current_user()
    if not user:
        flash("Please log in to continue.", "warning")
        return redirect(url_for("auth.login"))

    server_data, api_data = _assemble_dashboard_data(user)

    return render_template(
        "dashboard/overview.html",
        user=user,
        recent_events=server_data["recent_events"],
        stats=server_data["stats"],
        risk_breakdown=server_data["risk_breakdown"],
        chart_points=server_data["chart_points"],
        dashboard_api_data=api_data,
        dashboard_data_endpoint=url_for("dashboard.dashboard_data"),
    )


@dashboard_bp.route("/dashboard/data")
def dashboard_data():
    user = auth_service.get_current_user()
    if not user:
        return jsonify({"error": "unauthorized"}), 401

    _, api_data = _assemble_dashboard_data(user)
    return jsonify(api_data)
