"""Populate MongoDB with demo users and login events for the adaptive auth dashboard."""
from __future__ import annotations

import os
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

from bson import ObjectId

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def _load_env_file(filename: str = ".env") -> None:
    env_path = ROOT_DIR / filename
    if not env_path.exists():
        return
    for line in env_path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key and value and key not in os.environ:
            os.environ[key] = value


_load_env_file()

from app import create_app
from app.models import (
    create_login_event,
    create_user,
    get_user_by_username,
    update_user_last_login,
    users_collection,
)

# Sample locations to simulate ipapi responses
_LOCATIONS = [
    {"city": "San Francisco", "region": "California", "country": "United States", "country_code": "US"},
    {"city": "New York", "region": "New York", "country": "United States", "country_code": "US"},
    {"city": "Toronto", "region": "Ontario", "country": "Canada", "country_code": "CA"},
    {"city": "London", "region": "England", "country": "United Kingdom", "country_code": "GB"},
    {"city": "Berlin", "region": "Berlin", "country": "Germany", "country_code": "DE"},
    {"city": "Sydney", "region": "New South Wales", "country": "Australia", "country_code": "AU"},
]

_IP_ADDRESSES = [
    "35.177.0.1",
    "52.14.64.23",
    "104.244.42.1",
    "3.122.0.45",
    "13.55.18.64",
    "43.229.61.104",
]

_USER_PROFILES = [
    {
        "username": "jane.security",
        "email": "jane.security@example.com",
        "password": "Password123!",
        "mfa_enabled": True,
    },
    {
        "username": "sam.ops",
        "email": "sam.ops@example.com",
        "password": "Password123!",
        "mfa_enabled": True,
    },
    {
        "username": "maria.finance",
        "email": "maria.finance@example.com",
        "password": "Password123!",
        "mfa_enabled": False,
    },
]


def _generate_events(user_id: ObjectId, total: int) -> list[dict]:
    events: list[dict] = []
    now = datetime.utcnow()
    for i in range(total):
        timestamp = now - timedelta(hours=random.randint(0, 72), minutes=random.randint(0, 59))
        success = random.random() > 0.15  # 85% success rate
        risk_level = random.choices(
            population=["low", "medium", "high"],
            weights=[0.65, 0.25, 0.10],
            k=1,
        )[0]
        risk_score = {
            "low": random.randint(0, 35),
            "medium": random.randint(40, 69),
            "high": random.randint(70, 95),
        }[risk_level]
        triggered_mfa = risk_level != "low"

        reasons = []
        if risk_level == "medium":
            reasons.append("Login outside typical hours")
        elif risk_level == "high":
            reasons.extend(["New device fingerprint detected", "Login from unusual location"])
        elif not success:
            reasons.append("Repeated failed attempts")

        ip_address = random.choice(_IP_ADDRESSES)
        location = random.choice(_LOCATIONS)

        events.append(
            {
                "user_id": user_id,
                "ip_address": ip_address,
                "device_fingerprint": f"device-{random.randint(1, 6)}",
                "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/537.36",
                "timestamp": timestamp,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "reasons": reasons,
                "success": success,
                "triggered_mfa": triggered_mfa,
                "geo": location,
            }
        )
    return events


def seed_demo_users(total_events: int = 120) -> None:
    app = create_app()
    with app.app_context():
        created = 0
        events_created = 0
        for profile in _USER_PROFILES:
            user = get_user_by_username(profile["username"])
            if not user:
                user = create_user(profile["username"], profile["email"], profile["password"])
                # update MFA preference
                users_collection().update_one(
                    {"_id": user["_id"]},
                    {"$set": {"mfa_enabled": profile.get("mfa_enabled", True)}}
                )
                created += 1
            events = _generate_events(user["_id"], total_events)
            for event in events:
                create_login_event(event)
            events_created += len(events)

            # Update last_login with the latest successful event
            successful_events = [event for event in events if event["success"]]
            if successful_events:
                latest_timestamp = max(event["timestamp"] for event in successful_events)
                update_user_last_login(user["_id"], latest_timestamp)

        print(f"Users created: {created}")
        print(f"Login events inserted: {events_created}")


if __name__ == "__main__":
    seed_demo_users()
