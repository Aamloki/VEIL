import os


class Config:
    SECRET_KEY = os.environ.get("VEIL_SECRET_KEY", os.urandom(32))
    DEBUG = os.environ.get("FLASK_DEBUG", "False").lower() == "true"

    # Controlled HTTP client settings
    REQUEST_TIMEOUT = (5, 10)  # (connect_timeout, read_timeout) in seconds
    MAX_FETCH_SECONDS = 15  # total wall-clock budget across redirects and body reads
    MAX_REDIRECTS = 5
    MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB decompressed cap
    MAX_COMPRESSED_BYTES = 4 * 1024 * 1024  # 4 MB compressed wire cap
    USER_AGENT = "VEIL-Security-Inspector/1.0 (+https://example.local/veil)"

    # Allowed schemes and ports for SSRF defense
    ALLOWED_SCHEMES = {"http", "https"}
    ALLOWED_PORTS = {80, 443}
    ALLOW_NAT64 = os.environ.get("VEIL_ALLOW_NAT64", "False").lower() == "true"

    # QR image decompression protection
    MAX_QR_IMAGE_PIXELS = 4_000_000

    # Rate limiting defaults (requests per window per client IP)
    RATE_LIMIT_ENABLED = os.environ.get("VEIL_RATE_LIMIT_ENABLED", "True").lower() == "true"
    RATE_LIMIT_WINDOW_SECONDS = 60
    RATE_LIMIT_HEAVY_MAX = 20
    RATE_LIMIT_LIGHT_MAX = 40
