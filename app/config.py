import os
from datetime import timedelta


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "super-secret-change-me")
    MONGO_URI = os.environ.get("MONGO_URI")
    MONGO_DB_NAME = os.environ.get("MONGO_DB_NAME", "user_behavior_analytics")
    MONGO_SERVER_SELECTION_TIMEOUT_MS = int(os.environ.get("MONGO_SERVER_SELECTION_TIMEOUT_MS", 5000))

    SESSION_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_HTTPONLY = True
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    MFA_CODE_EXPIRATION_MINUTES = int(os.environ.get("MFA_CODE_EXPIRATION_MINUTES", 5))
    RECOVERY_TOKEN_EXPIRATION_HOURS = int(os.environ.get("RECOVERY_TOKEN_EXPIRATION_HOURS", 1))

    RISK_MEDIUM_THRESHOLD = int(os.environ.get("RISK_MEDIUM_THRESHOLD", 40))
    RISK_HIGH_THRESHOLD = int(os.environ.get("RISK_HIGH_THRESHOLD", 70))

    IP_GEOLOCATION_URL = os.environ.get("IP_GEOLOCATION_URL", "https://ipapi.co/{ip}/json/")
    IP_GEOLOCATION_TIMEOUT = float(os.environ.get("IP_GEOLOCATION_TIMEOUT", 4.0))

    SMTP_HOST = os.environ.get("SMTP_HOST")
    SMTP_PORT = int(os.environ.get("SMTP_PORT", 587))
    SMTP_USERNAME = os.environ.get("SMTP_USERNAME")
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD")
    SMTP_FROM_EMAIL = os.environ.get("SMTP_FROM_EMAIL")
    SMTP_USE_TLS = os.environ.get("SMTP_USE_TLS", "true").lower() == "true"
    SMTP_USE_SSL = os.environ.get("SMTP_USE_SSL", "false").lower() == "true"
    SMTP_TIMEOUT = float(os.environ.get("SMTP_TIMEOUT", 10.0))

    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")
