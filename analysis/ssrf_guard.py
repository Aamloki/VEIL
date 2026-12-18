import ipaddress
import socket
from urllib.parse import urlparse, urlunparse


class SSRFError(ValueError):
    """Raised when a URL fails security validation or SSRF checks."""


NAT64_WELL_KNOWN_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")
BLOCKED_HOSTNAMES = {"localhost", "local", "internal", "arpa", "metadata.google.internal"}
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".arpa")


def _is_public_ip(ip_str: str, allow_nat64: bool = False) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif allow_nat64 and ip in NAT64_WELL_KNOWN_NETWORK:
            # Opt-in RFC 6052 DNS64/NAT64 unwrapping; disabled by default in production.
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        elif ip.sixtofour:
            ip = ip.sixtofour

    # Block non-global addresses (private, loopback, link-local, multicast, reserved, unspecified, site-local)
    return ip.is_global and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or getattr(ip, "is_site_local", False)
    )


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def validate_and_normalize_url(
    raw_url: str,
    allowed_schemes: set,
    allowed_ports: set,
    allow_nat64: bool = False,
) -> tuple[str, str]:
    """
    Validates syntax, scheme, port, hostname, and DNS resolution against SSRF rules.
    Returns (normalized_url, resolved_ip).
    """
    if not raw_url or not isinstance(raw_url, str):
        raise SSRFError("URL must be a non-empty string.")

    url = raw_url.strip()
    if len(url) > 2048:
        raise SSRFError("URL exceeds maximum allowed length of 2048 characters.")

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise SSRFError("URL contains invalid control characters.")

    if "://" not in url:
        url = f"https://{url}"

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise SSRFError(f"Unsupported URL scheme '{scheme}'. Only HTTP and HTTPS are permitted.")

    if not parsed.hostname:
        raise SSRFError("URL must include a valid hostname.")

    if parsed.username or parsed.password:
        raise SSRFError("Embedded credentials in URLs are not permitted.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFError("URL contains an invalid port number.") from exc

    if port is not None and port not in allowed_ports:
        raise SSRFError(f"Port {port} is not allowed. Only standard web ports (80, 443) are permitted.")

    hostname = parsed.hostname.lower().rstrip(".")
    if not hostname:
        raise SSRFError("URL must include a valid hostname.")

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_SUFFIXES):
        raise SSRFError("Access to internal hostnames is blocked.")

    if not _is_ip_literal(hostname) and "." not in hostname:
        raise SSRFError("Single-label internal hostnames are not permitted.")

    try:
        addr_info = socket.getaddrinfo(hostname, port or (443 if scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SSRFError(f"Could not resolve hostname '{hostname}'.") from exc

    resolved_ips = {item[4][0] for item in addr_info}
    if not resolved_ips:
        raise SSRFError(f"No IP addresses resolved for '{hostname}'.")

    clean_ips = []
    for ip in sorted(resolved_ips):
        clean_ip = ip.split("%")[0]
        if not _is_public_ip(clean_ip, allow_nat64=allow_nat64):
            raise SSRFError(f"Target resolves to a restricted or non-public IP address ({clean_ip}).")
        clean_ips.append(clean_ip)

    # Prefer IPv4 when both IPv4 and IPv6 resolve, for broadest TLS/socket compatibility
    ipv4_ips = [ip for ip in clean_ips if ":" not in ip]
    primary_ip = ipv4_ips[0] if ipv4_ips else clean_ips[0]
    return parsed.geturl(), primary_ip


def build_pinned_url(normalized_url: str, pinned_ip: str) -> tuple[str, str, str]:
    """
    Rewrites normalized_url to connect directly to pinned_ip while preserving path/query.
    Returns (pinned_url, ascii_hostname, host_header).
    """
    parsed = urlparse(normalized_url)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise SSRFError("URL contains an invalid internationalized hostname.") from exc

    port = parsed.port
    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    pinned_netloc = f"{ip_host}:{port}" if port is not None else ip_host

    orig_host_display = f"[{ascii_hostname}]" if ":" in ascii_hostname else ascii_hostname
    host_header = f"{orig_host_display}:{port}" if port is not None else orig_host_display

    pinned_url = urlunparse((
        parsed.scheme,
        pinned_netloc,
        parsed.path or "/",
        parsed.params,
        parsed.query,
        "",
    ))
    return pinned_url, ascii_hostname, host_header
