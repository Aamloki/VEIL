import ipaddress
import socket
from urllib.parse import urlparse


class SSRFError(ValueError):
    """Raised when a URL fails security validation or SSRF checks."""


NAT64_WELL_KNOWN_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")


def _is_public_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip in NAT64_WELL_KNOWN_NETWORK:
            # DNS64/NAT64 (RFC 6052) embeds the target IPv4 in the low 32 bits;
            # validate that IPv4 so public sites work on NAT64 networks while
            # private/loopback/link-local targets remain blocked.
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


def validate_and_normalize_url(raw_url: str, allowed_schemes: set, allowed_ports: set) -> tuple[str, str]:
    """
    Validates syntax, scheme, port, and DNS resolution against SSRF rules.
    Returns (normalized_url, resolved_ip).
    """
    if not raw_url or not isinstance(raw_url, str):
        raise SSRFError("URL must be a non-empty string.")

    url = raw_url.strip()
    if len(url) > 2048:
        raise SSRFError("URL exceeds maximum allowed length of 2048 characters.")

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

    hostname = parsed.hostname.lower().strip(".")
    if hostname in {"localhost", "metadata.google.internal"}:
        raise SSRFError("Access to internal hostnames is blocked.")

    try:
        addr_info = socket.getaddrinfo(hostname, port or (443 if scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SSRFError(f"Could not resolve hostname '{hostname}'.") from exc

    resolved_ips = {item[4][0] for item in addr_info}
    if not resolved_ips:
        raise SSRFError(f"No IP addresses resolved for '{hostname}'.")

    for ip in resolved_ips:
        clean_ip = ip.split("%")[0]
        if not _is_public_ip(clean_ip):
            raise SSRFError(f"Target resolves to a restricted or non-public IP address ({clean_ip}).")

    primary_ip = next(iter(sorted(resolved_ips))).split("%")[0]
    return parsed.geturl(), primary_ip
