import os


class Config:
    SECRET_KEY = os.environ.get("VEIL_SECRET_KEY", os.urandom(32))
    DEBUG = os.environ.get("FLASK_DEBUG", "False").lower() == "true"

    # Controlled HTTP client settings
    REQUEST_TIMEOUT = (5, 10)  # (connect_timeout, read_timeout) in seconds
    MAX_REDIRECTS = 5
    MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB cap to prevent memory exhaustion
    USER_AGENT = "VEIL-Security-Inspector/1.0 (+https://example.local/veil)"

    # Allowed schemes and ports for SSRF defense
    ALLOWED_SCHEMES = {"http", "https"}
    ALLOWED_PORTS = {80, 443}
