from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Optional

from flask import current_app


class EmailConfigurationError(RuntimeError):
    pass


def _smtp_settings() -> dict:
    config = current_app.config
    host = config.get("SMTP_HOST")
    if not host:
        raise EmailConfigurationError("SMTP_HOST must be configured to send emails")

    username = config.get("SMTP_USERNAME")
    password = config.get("SMTP_PASSWORD")
    from_email = config.get("SMTP_FROM_EMAIL") or username
    if not from_email:
        raise EmailConfigurationError("SMTP_FROM_EMAIL or SMTP_USERNAME must be provided")

    return {
        "host": host,
        "port": config.get("SMTP_PORT", 587),
        "username": username,
        "password": password,
        "from_email": from_email,
        "use_tls": config.get("SMTP_USE_TLS", True),
        "use_ssl": config.get("SMTP_USE_SSL", False),
        "timeout": config.get("SMTP_TIMEOUT", 10.0),
    }


def send_email(recipient: str, subject: str, body: str, *, reply_to: Optional[str] = None) -> None:
    """Send an SMTP email using the configured server."""
    settings = _smtp_settings()

    message = EmailMessage()
    message["To"] = recipient
    message["Subject"] = subject
    message["From"] = settings["from_email"]
    if reply_to:
        message["Reply-To"] = reply_to
    message.set_content(body)

    logger = current_app.logger
    logger.debug("Sending email to %s via %s:%s", recipient, settings["host"], settings["port"])

    if settings["use_ssl"]:
        smtp_class = smtplib.SMTP_SSL
    else:
        smtp_class = smtplib.SMTP

    with smtp_class(settings["host"], settings["port"], timeout=settings["timeout"]) as smtp:
        if not settings["use_ssl"] and settings["use_tls"]:
            smtp.starttls()
        if settings["username"] and settings["password"]:
            smtp.login(settings["username"], settings["password"])
        smtp.send_message(message)

    logger.info("Email delivered to %s | %s", recipient, subject)
