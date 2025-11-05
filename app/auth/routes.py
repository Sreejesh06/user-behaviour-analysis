from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta
from typing import Optional

from bson import ObjectId
from flask import (Blueprint, current_app, flash, redirect, render_template, request,
                   session, url_for)

from ..models import (
    create_login_event,
    create_user,
    get_login_event,
    get_recovery_token,
    get_user_by_email,
    get_user_by_id,
    get_user_by_username,
    mark_recovery_token_used,
    recovery_token_is_valid,
    set_user_password,
    update_login_event,
    update_user_last_login,
    upsert_recovery_token,
    verify_password,
)
from ..services import auth as auth_service
from ..services.email import EmailConfigurationError, send_email
from ..services.geo import lookup_ip_details
from ..services.mfa import issue_code, verify_code
from ..services.risk import score_login

auth_bp = Blueprint("auth", __name__)


def _object_id(value: Optional[str | ObjectId]) -> Optional[ObjectId]:
    if value is None:
        return None
    if isinstance(value, ObjectId):
        return value
    try:
        return ObjectId(value)
    except Exception:
        return None


@auth_bp.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard.overview"))
    return redirect(url_for("auth.login"))


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not username or not email or not password:
            flash("All fields are required.", "danger")
            return render_template("auth/register.html")

        if password != confirm:
            flash("Passwords do not match.", "danger")
            return render_template("auth/register.html", username=username, email=email)

        if get_user_by_username(username):
            flash("Username already taken.", "danger")
            return render_template("auth/register.html", email=email)

        if get_user_by_email(email):
            flash("Email already registered.", "danger")
            return render_template("auth/register.html", username=username)

        create_user(username=username, email=email, password=password)
        flash("Account created. You can sign in now.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("dashboard.overview"))

    if request.method == "POST":
        username_input = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        ip_address = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()
        user_agent = request.headers.get("User-Agent", "unknown")
        device_fingerprint = hashlib.sha256(user_agent.encode()).hexdigest()
        login_time = datetime.utcnow()

        user = get_user_by_username(username_input)
        if not user or not verify_password(user, password):
            if user:
                create_login_event(
                    {
                        "user_id": user["_id"],
                        "ip_address": ip_address,
                        "device_fingerprint": device_fingerprint,
                        "user_agent": user_agent,
                        "timestamp": login_time,
                        "success": False,
                        "failure_reason": "invalid_credentials",
                    }
                )
            flash("Invalid username or password.", "danger")
            return render_template("auth/login.html", username=username_input)

        geo = lookup_ip_details(ip_address)
        outcome = score_login(user, login_time, ip_address, device_fingerprint, user_agent, geo)

        triggered_mfa = False
        require_mfa = bool(user.get("mfa_enabled", True)) and outcome.level in {"medium", "high"}

        if require_mfa:
            try:
                issue_code(user)
            except EmailConfigurationError as exc:
                current_app.logger.error("Unable to issue MFA code: %s", exc)
                flash("We could not send a verification code. Please try again later.", "danger")
                return render_template("auth/login.html", username=username_input)
            triggered_mfa = True

        event_id = create_login_event(
            {
                "user_id": user["_id"],
                "ip_address": ip_address,
                "device_fingerprint": device_fingerprint,
                "user_agent": user_agent,
                "timestamp": login_time,
                "risk_score": outcome.score,
                "risk_level": outcome.level,
                "reasons": outcome.reasons,
                "success": not triggered_mfa,
                "triggered_mfa": triggered_mfa,
                "geo": geo,
            }
        )

        if triggered_mfa and event_id:
            session["pending_user_id"] = str(user["_id"])
            session["pending_login_event_id"] = str(event_id)
            session["login_reasons"] = outcome.reasons
            flash("We need to verify this login before letting you in.", "info")
            return redirect(url_for("auth.mfa"))

        update_user_last_login(user["_id"], login_time)
        auth_service.log_in_user(user)
        session.pop("pending_user_id", None)
        session.pop("pending_login_event_id", None)
        session["last_login_risk_level"] = outcome.level
        session["last_login_reasons"] = outcome.reasons
        session.pop("login_reasons", None)
        flash("Welcome back!", "success")
        return redirect(url_for("dashboard.overview"))

    return render_template("auth/login.html")


@auth_bp.route("/mfa", methods=["GET", "POST"])
def mfa():
    user_id = session.get("pending_user_id")
    if not user_id:
        flash("Start from the login page.", "info")
        return redirect(url_for("auth.login"))

    user = get_user_by_id(user_id)
    if not user:
        session.pop("pending_user_id", None)
        flash("Account no longer exists.", "danger")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        if not code:
            flash("Code is required.", "danger")
            return render_template("auth/mfa.html", reasons=session.get("login_reasons", []))

        if verify_code(user, code):
            auth_service.log_in_user(user)
            event_id_str = session.get("pending_login_event_id")
            event_id = _object_id(event_id_str)
            if event_id:
                event = get_login_event(event_id)
                if event:
                    update_login_event(
                        event_id,
                        {
                            "success": True,
                            "triggered_mfa": True,
                            "verified_at": datetime.utcnow(),
                        },
                    )
                    session["last_login_risk_level"] = event.get("risk_level", "low")
                    session["last_login_reasons"] = event.get("reasons", [])
                    timestamp = event.get("timestamp") or datetime.utcnow()
                    update_user_last_login(user["_id"], timestamp)
                else:
                    update_user_last_login(user["_id"], datetime.utcnow())
            else:
                update_user_last_login(user["_id"], datetime.utcnow())
            session.pop("pending_user_id", None)
            session.pop("pending_login_event_id", None)
            session.pop("login_reasons", None)
            flash("Verification complete.", "success")
            return redirect(url_for("dashboard.overview"))

        flash("Incorrect verification code.", "danger")

    return render_template("auth/mfa.html", reasons=session.get("login_reasons", []))


@auth_bp.route("/mfa/resend", methods=["POST"])
def resend_mfa():
    user_id = session.get("pending_user_id")
    if not user_id:
        flash("No MFA challenge in progress.", "info")
        return redirect(url_for("auth.login"))

    user = get_user_by_id(user_id)
    if not user:
        flash("Account not found.", "danger")
        return redirect(url_for("auth.login"))

    try:
        issue_code(user)
    except EmailConfigurationError as exc:
        current_app.logger.error("Unable to resend MFA code: %s", exc)
        flash("We could not send a new verification code. Please try again later.", "danger")
        return redirect(url_for("auth.mfa"))
    flash("We sent a fresh verification code.", "info")
    return redirect(url_for("auth.mfa"))


@auth_bp.route("/recover", methods=["GET", "POST"])
def recover():
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip()
        if not identifier:
            flash("Enter your username or email address.", "danger")
            return render_template("auth/recover.html")

        user = get_user_by_username(identifier) or get_user_by_email(identifier)
        if not user:
            flash("If that account exists, a recovery link will be emailed.", "info")
            return redirect(url_for("auth.login"))

        token_value = secrets.token_urlsafe(32)
        expires_at = datetime.utcnow() + timedelta(hours=current_app.config["RECOVERY_TOKEN_EXPIRATION_HOURS"])
        upsert_recovery_token(user["_id"], token_value, expires_at)

        reset_url = url_for("auth.reset_with_token", token=token_value, _external=True)
        subject = "Account recovery"
        body = (
            "We received a request to reset your password.\n\n"
            f"Use the link below within the next hour:\n{reset_url}\n\n"
            "If you did not request this, you can ignore the message."
        )

        try:
            send_email(user["email"], subject, body)
        except EmailConfigurationError as exc:
            current_app.logger.error("Unable to send recovery email: %s", exc)
            flash("We could not send the recovery email. Please contact support.", "danger")
            return render_template("auth/recover.html")
        flash("Recovery instructions sent.", "info")
        return redirect(url_for("auth.login"))

    return render_template("auth/recover.html")


@auth_bp.route("/recover/<token>", methods=["GET", "POST"])
def reset_with_token(token: str):
    record = get_recovery_token(token)
    if not recovery_token_is_valid(record):
        flash("This recovery link is invalid or expired.", "danger")
        return redirect(url_for("auth.login"))

    user = get_user_by_id(record["user_id"])
    if not user:
        flash("Account no longer exists.", "danger")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if not password:
            flash("Password is required.", "danger")
            return render_template("auth/reset_password.html")
        if password != confirm:
            flash("Passwords do not match.", "danger")
            return render_template("auth/reset_password.html")

        set_user_password(user["_id"], password)
        mark_recovery_token_used(record["_id"])
        flash("Your password has been reset. You can sign in now.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/reset_password.html")


@auth_bp.route("/logout")
def logout():
    auth_service.log_out_user()
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))
