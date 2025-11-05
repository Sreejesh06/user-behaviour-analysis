from __future__ import annotations

from typing import Optional

from flask import session

from ..models import get_user_by_id


def get_current_user() -> Optional[dict]:
    user_id = session.get("user_id")
    if not user_id:
        return None
    return get_user_by_id(user_id)


def log_in_user(user: dict) -> None:
    session["user_id"] = str(user["_id"])
    session["username"] = user.get("username")


def log_out_user() -> None:
    session_keys = ["user_id", "username", "pending_user_id", "pending_login_event_id", "login_reasons"]
    for key in session_keys:
        session.pop(key, None)
