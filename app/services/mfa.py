from __future__ import annotations

import secrets
from datetime import datetime, timedelta

from flask import current_app

from ..models import consume_mfa_code, create_mfa_code, get_active_mfa_code
from .email import send_email


def issue_code(user: dict) -> None:
    """Generate a one-time MFA code and send it to the real SMTP channel."""
    code = f"{secrets.randbelow(1_000_000):06d}"
    expires_at = datetime.utcnow() + timedelta(minutes=current_app.config["MFA_CODE_EXPIRATION_MINUTES"])
    create_mfa_code(user["_id"], code, expires_at)

    subject = "Your adaptive authentication code"
    body = (
        "We detected a higher risk login and need a quick confirmation.\n\n"
        f"Your one-time verification code is: {code}\n"
        "This code will expire in a few minutes."
    )
    send_email(user["email"], subject, body)


def verify_code(user: dict, code: str) -> bool:
    """Validate the provided code and mark it consumed when correct."""
    record = get_active_mfa_code(user["_id"], code)
    if not record:
        return False

    consume_mfa_code(record["_id"])
    return True
