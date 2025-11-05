from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional

from flask import current_app

from ..models import recent_failed_logins, recent_successful_logins, typical_login_window


@dataclass(slots=True)
class RiskOutcome:
    score: int
    level: str
    reasons: list[str]


class RiskScorer:
    """Encapsulates adaptive risk scoring so new signals are easy to add."""

    def __init__(
        self,
        user: dict,
        login_time: datetime,
        ip_address: str,
        device_fingerprint: str,
        user_agent: str,
        geo: Optional[dict[str, object]] = None,
    ) -> None:
        self.user = user
        self.user_id = user["_id"]
        self.login_time = login_time
        self.ip_address = ip_address
        self.device_fingerprint = device_fingerprint
        self.user_agent = user_agent
        self.geo = geo or {}
        self.reasons: list[str] = []
        self.score = 10  # Baseline score to keep values above zero.
        self._recent_success_cache: list[dict] | None = None
        self._recent_success_cache_limit = 0

    def evaluate(self) -> RiskOutcome:
        self._check_ip_history()
        self._check_device_history()
        self._check_location_history()
        self._check_login_hour()
        self._check_failed_attempts()
        self._check_long_absence()

        thresholds = current_app.config
        high = thresholds.get("RISK_HIGH_THRESHOLD", 70)
        medium = thresholds.get("RISK_MEDIUM_THRESHOLD", 40)

        level = "low"
        if self.score >= high:
            level = "high"
        elif self.score >= medium:
            level = "medium"

        return RiskOutcome(score=self.score, level=level, reasons=self.reasons)

    # Individual risk signals -------------------------------------------------

    def _check_ip_history(self) -> None:
        recent = self._recent_successful_events(limit=15)
        known_ips = {event.get("ip_address") for event in recent if event.get("ip_address")}
        if known_ips and self.ip_address not in known_ips:
            self.score += 30
            self.reasons.append("Login from new IP address")
        elif not known_ips:
            self.score += 5
            self.reasons.append("No IP history available")

    def _check_device_history(self) -> None:
        recent = self._recent_successful_events(limit=15)
        known_devices = {event.get("device_fingerprint") for event in recent if event.get("device_fingerprint")}
        if known_devices and self.device_fingerprint not in known_devices:
            self.score += 20
            self.reasons.append("New device fingerprint detected")
        elif not known_devices:
            self.score += 5
            self.reasons.append("No trusted device history")

    def _check_location_history(self) -> None:
        country_code = self.geo.get("country_code") if isinstance(self.geo, dict) else None
        region = self.geo.get("region") if isinstance(self.geo, dict) else None
        if not country_code and not region:
            if not self.geo:
                self.reasons.append("IP location unavailable")
                self.score += 5
            return

        recent = self._recent_successful_events(limit=20)
        known_locations = {
            (event.get("geo", {}).get("country_code"), event.get("geo", {}).get("region"))
            for event in recent
            if event.get("geo")
        }
        current_location = (country_code, region)
        if known_locations and current_location not in known_locations:
            description = ", ".join(part for part in (self.geo.get("city"), self.geo.get("country")) if part)
            detail = description or "unrecognized location"
            self.score += 25
            self.reasons.append(f"Login from unusual location ({detail})")
        elif not known_locations:
            self.score += 5
            self.reasons.append("No location history available")

    def _check_login_hour(self) -> None:
        window = typical_login_window(self.user_id)
        hour = self.login_time.hour
        if window is None:
            self.score += 5
            self.reasons.append("Insufficient behavior history")
            return

        start, end = window
        in_window = False
        if start <= end:
            in_window = start <= hour <= end
        else:  # Handles wraparound midnight windows
            in_window = hour >= start or hour <= end
        if not in_window:
            self.score += 20
            self.reasons.append("Login outside typical hours")

    def _check_failed_attempts(self) -> None:
        window_start = self.login_time - timedelta(minutes=30)
        failures = recent_failed_logins(self.user_id, since=window_start)
        if len(failures) >= 3:
            self.score += 25
            self.reasons.append("Multiple failed logins in the last 30 minutes")

    def _check_long_absence(self) -> None:
        last_login = self.user.get("last_login_at")
        if not last_login:
            return
        gap = self.login_time - last_login
        if gap > timedelta(days=30):
            self.score += 15
            self.reasons.append("User returning after long absence")

    # Helper queries ---------------------------------------------------------

    def _recent_successful_events(self, limit: int) -> list[dict]:
        if self._recent_success_cache is None or self._recent_success_cache_limit < limit:
            self._recent_success_cache = recent_successful_logins(self.user_id, limit=limit)
            self._recent_success_cache_limit = limit
        return self._recent_success_cache[:limit]


def score_login(
    user: dict,
    login_time: datetime,
    ip_address: str,
    device_fingerprint: str,
    user_agent: str,
    geo: Optional[dict[str, object]] = None,
) -> RiskOutcome:
    scorer = RiskScorer(user, login_time, ip_address, device_fingerprint, user_agent, geo)
    return scorer.evaluate()
