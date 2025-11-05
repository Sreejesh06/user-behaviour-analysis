from __future__ import annotations

from typing import Any, Optional

import requests
from flask import current_app


def lookup_ip_details(ip_address: str) -> Optional[dict[str, Any]]:
    """Fetch geolocation data for an IP address using ipapi.co."""
    if not ip_address or ip_address == "unknown":
        return None

    url_template = current_app.config.get("IP_GEOLOCATION_URL", "https://ipapi.co/{ip}/json/")
    timeout = current_app.config.get("IP_GEOLOCATION_TIMEOUT", 4.0)
    url = url_template.format(ip=ip_address)

    try:
        response = requests.get(url, timeout=timeout)
        response.raise_for_status()
        payload = response.json()
    except requests.RequestException as exc:  # pragma: no cover - network dependent
        current_app.logger.warning("Failed to fetch geolocation for %s: %s", ip_address, exc)
        return None
    except ValueError:
        current_app.logger.warning("Received non-JSON response from geolocation service for %s", ip_address)
        return None

    if payload.get("error"):
        current_app.logger.info("Geolocation service returned error for %s: %s", ip_address, payload.get("reason"))
        return None

    return {
        "ip": ip_address,
        "city": payload.get("city"),
        "region": payload.get("region"),
        "country": payload.get("country_name"),
        "country_code": payload.get("country"),
        "latitude": payload.get("latitude"),
        "longitude": payload.get("longitude"),
        "timezone": payload.get("timezone"),
        "postal": payload.get("postal"),
    }
