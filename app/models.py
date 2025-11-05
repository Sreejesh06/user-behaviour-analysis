from __future__ import annotations

from datetime import datetime
from typing import Any, Optional, Sequence

from bson import ObjectId
from werkzeug.security import check_password_hash, generate_password_hash

from .extensions import get_db


def _db():
    return get_db()


def users_collection():
    return _db()["users"]


def login_events_collection():
    return _db()["login_events"]


def mfa_codes_collection():
    return _db()["mfa_codes"]


def recovery_tokens_collection():
    return _db()["recovery_tokens"]


def ensure_indexes() -> None:
    users_collection().create_index("username_lower", unique=True)
    users_collection().create_index("email_lower", unique=True)
    login_events_collection().create_index([("user_id", 1), ("timestamp", -1)])
    login_events_collection().create_index("ip_address")
    mfa_codes_collection().create_index([("user_id", 1), ("expires_at", -1)])
    recovery_tokens_collection().create_index("token", unique=True)


def create_user(username: str, email: str, password: str) -> dict[str, Any]:
    now = datetime.utcnow()
    doc = {
        "username": username,
        "username_lower": username.lower(),
        "email": email,
        "email_lower": email.lower(),
        "password_hash": generate_password_hash(password),
        "created_at": now,
        "last_login_at": None,
        "mfa_enabled": True,
    }
    result = users_collection().insert_one(doc)
    doc["_id"] = result.inserted_id
    return doc


def update_user_last_login(user_id: ObjectId, timestamp: datetime) -> None:
    users_collection().update_one({"_id": user_id}, {"$set": {"last_login_at": timestamp}})


def get_user_by_username(username: str) -> Optional[dict[str, Any]]:
    return users_collection().find_one({"username_lower": username.lower()})


def get_user_by_email(email: str) -> Optional[dict[str, Any]]:
    return users_collection().find_one({"email_lower": email.lower()})


def get_user_by_id(user_id: str | ObjectId | None) -> Optional[dict[str, Any]]:
    if not user_id:
        return None
    try:
        oid = ObjectId(user_id) if not isinstance(user_id, ObjectId) else user_id
    except Exception:
        return None
    return users_collection().find_one({"_id": oid})


def verify_password(user: dict[str, Any], raw_password: str) -> bool:
    return check_password_hash(user.get("password_hash", ""), raw_password)


def set_user_password(user_id: ObjectId, raw_password: str) -> None:
    users_collection().update_one({"_id": user_id}, {"$set": {"password_hash": generate_password_hash(raw_password)}})


def create_login_event(event: dict[str, Any]) -> ObjectId:
    event_with_ts = {**event, "timestamp": event.get("timestamp", datetime.utcnow())}
    event_with_ts.setdefault("triggered_mfa", False)
    event_with_ts.setdefault("reasons", [])
    result = login_events_collection().insert_one(event_with_ts)
    return result.inserted_id


def update_login_event(event_id: ObjectId, updates: dict[str, Any]) -> None:
    login_events_collection().update_one({"_id": event_id}, {"$set": updates})


def get_login_event(event_id: ObjectId) -> Optional[dict[str, Any]]:
    return login_events_collection().find_one({"_id": event_id})


def get_recent_login_events(user_id: ObjectId, limit: int = 15) -> list[dict[str, Any]]:
    cursor = (
        login_events_collection()
        .find({"user_id": user_id})
        .sort("timestamp", -1)
        .limit(limit)
    )
    return list(cursor)


def count_login_events(user_id: ObjectId, success: Optional[bool] = None) -> int:
    query: dict[str, Any] = {"user_id": user_id}
    if success is not None:
        query["success"] = success
    return login_events_collection().count_documents(query)


def count_mfa_challenges(user_id: ObjectId) -> int:
    return login_events_collection().count_documents({"user_id": user_id, "triggered_mfa": True})


def recent_failed_logins(user_id: ObjectId, since: datetime) -> Sequence[dict[str, Any]]:
    cursor = (
        login_events_collection()
        .find({"user_id": user_id, "success": False, "timestamp": {"$gte": since}})
        .sort("timestamp", -1)
    )
    return list(cursor)


def recent_successful_logins(user_id: ObjectId, limit: int) -> list[dict[str, Any]]:
    cursor = (
        login_events_collection()
        .find({"user_id": user_id, "success": True})
        .sort("timestamp", -1)
        .limit(limit)
    )
    return list(cursor)


def typical_login_window(user_id: ObjectId) -> Optional[tuple[int, int]]:
    events = recent_successful_logins(user_id, limit=20)
    if len(events) < 5:
        return None
    hours = [event["timestamp"].hour for event in events if event.get("timestamp")]
    if not hours:
        return None
    avg_hour = sum(hours) // len(hours)
    window = 2
    return ((avg_hour - window) % 24, (avg_hour + window) % 24)


def create_mfa_code(user_id: ObjectId, code: str, expires_at: datetime) -> ObjectId:
    result = mfa_codes_collection().insert_one(
        {
            "user_id": user_id,
            "code": code,
            "expires_at": expires_at,
            "consumed_at": None,
        }
    )
    return result.inserted_id


def get_active_mfa_code(user_id: ObjectId, code: str) -> Optional[dict[str, Any]]:
    now = datetime.utcnow()
    return mfa_codes_collection().find_one(
        {
            "user_id": user_id,
            "code": code,
            "consumed_at": None,
            "expires_at": {"$gte": now},
        },
        sort=[("expires_at", -1)],
    )


def consume_mfa_code(code_id: ObjectId) -> None:
    mfa_codes_collection().update_one({"_id": code_id}, {"$set": {"consumed_at": datetime.utcnow()}})


def purge_expired_codes() -> None:
    now = datetime.utcnow()
    mfa_codes_collection().delete_many({"expires_at": {"$lt": now}, "consumed_at": None})
    recovery_tokens_collection().delete_many({"expires_at": {"$lt": now}, "used_at": None})


def upsert_recovery_token(user_id: ObjectId, token: str, expires_at: datetime) -> ObjectId:
    recovery_tokens_collection().delete_many({"user_id": user_id, "used_at": None})
    result = recovery_tokens_collection().insert_one(
        {
            "user_id": user_id,
            "token": token,
            "expires_at": expires_at,
            "used_at": None,
        }
    )
    return result.inserted_id


def get_recovery_token(token: str) -> Optional[dict[str, Any]]:
    return recovery_tokens_collection().find_one({"token": token})


def mark_recovery_token_used(token_id: ObjectId) -> None:
    recovery_tokens_collection().update_one({"_id": token_id}, {"$set": {"used_at": datetime.utcnow()}})


def recovery_token_is_valid(record: Optional[dict[str, Any]]) -> bool:
    if not record:
        return False
    if record.get("used_at"):
        return False
    expires_at = record.get("expires_at")
    if not isinstance(expires_at, datetime):
        return False
    return expires_at >= datetime.utcnow()
