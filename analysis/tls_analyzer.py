import datetime
import socket
import ssl
from urllib.parse import urlparse


def analyze_tls(final_url: str, pinned_ip: str | None = None, timeout: float = 4.0) -> dict:
    """
    Passively inspects the TLS handshake and leaf certificate for HTTPS targets.
    Connects to pinned_ip when provided to prevent DNS-rebinding TOCTOU while
    verifying the certificate against the target hostname via SNI.
    """
    parsed = urlparse(final_url)
    if parsed.scheme.lower() != "https":
        return {
            "enabled": False,
            "protocol": None,
            "issuer": None,
            "subject": None,
            "expires_in_days": None,
            "findings": [],
        }

    hostname = (parsed.hostname or "").strip("[]").rstrip(".")
    try:
        server_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        server_hostname = hostname
    connect_target = pinned_ip.strip("[]") if pinned_ip else server_hostname
    port = parsed.port or 443
    findings = []

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((connect_target, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=server_hostname) as ssock:
                protocol = ssock.version()
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        findings.append({
            "category": "TLS",
            "title": "TLS Certificate Verification Warning",
            "severity": "high",
            "evidence": f"Certificate verification error: {exc}.",
            "remediation": "Install a valid, trusted TLS certificate matching the domain name."
        })
        return {
            "enabled": True,
            "protocol": None,
            "issuer": None,
            "subject": None,
            "expires_in_days": None,
            "findings": findings,
        }
    except OSError:
        return {
            "enabled": True,
            "protocol": "Unknown",
            "issuer": None,
            "subject": None,
            "expires_in_days": None,
            "findings": [],
        }

    issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
    subject_dict = dict(x[0] for x in cert.get("subject", ()))
    issuer = issuer_dict.get("organizationName") or issuer_dict.get("commonName")
    subject = subject_dict.get("commonName")

    expires_in_days = None
    not_after = cert.get("notAfter")
    if not_after:
        try:
            expiry_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=datetime.timezone.utc
            )
            now = datetime.datetime.now(datetime.timezone.utc)
            expires_in_days = (expiry_dt - now).days
            if expires_in_days < 0:
                findings.append({
                    "category": "TLS",
                    "title": "Expired TLS Certificate",
                    "severity": "critical",
                    "evidence": f"Certificate expired {abs(expires_in_days)} days ago ({not_after}).",
                    "remediation": "Renew and deploy a valid TLS certificate immediately."
                })
            elif expires_in_days <= 14:
                findings.append({
                    "category": "TLS",
                    "title": "TLS Certificate Expiring Soon",
                    "severity": "medium",
                    "evidence": f"Certificate expires in {expires_in_days} days ({not_after}).",
                    "remediation": "Renew the TLS certificate before expiration and enable automated renewal."
                })
        except ValueError:
            pass

    if protocol in {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}:
        findings.append({
            "category": "TLS",
            "title": f"Deprecated TLS Protocol ({protocol})",
            "severity": "high",
            "evidence": f"Server negotiated {protocol}.",
            "remediation": "Disable TLS 1.0/1.1 and support only TLS 1.2 and TLS 1.3."
        })
    elif protocol == "TLSv1.2":
        findings.append({
            "category": "TLS",
            "title": "TLS 1.2 Negotiated (TLS 1.3 Recommended)",
            "severity": "info",
            "evidence": "Server negotiated TLSv1.2 instead of TLSv1.3.",
            "remediation": "Enable TLS 1.3 for improved forward secrecy and handshake performance."
        })

    return {
        "enabled": True,
        "protocol": protocol,
        "issuer": issuer,
        "subject": subject,
        "expires_in_days": expires_in_days,
        "findings": findings,
    }
