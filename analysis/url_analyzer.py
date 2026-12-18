import ipaddress
import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "verify", "secure", "account", "update",
    "banking", "password", "credential", "confirm", "wallet", "support"
}


def analyze_url(url: str, final_url: str, redirect_count: int) -> dict:
    parsed = urlparse(final_url)
    hostname = (parsed.hostname or "").lower()
    findings = []

    is_https = parsed.scheme.lower() == "https"
    if not is_https:
        findings.append({
            "category": "URL",
            "title": "Unencrypted HTTP Protocol",
            "severity": "high",
            "evidence": f"Final scheme is '{parsed.scheme}' ({final_url}).",
            "remediation": "Enforce HTTPS site-wide with a valid TLS certificate and redirect all HTTP traffic to HTTPS."
        })

    # Check if raw IP address is used instead of domain name
    uses_ip = False
    try:
        ipaddress.ip_address(hostname)
        uses_ip = True
        findings.append({
            "category": "URL",
            "title": "Direct IP Address Used as Hostname",
            "severity": "medium",
            "evidence": f"Hostname is a raw IP address: {hostname}.",
            "remediation": "Serve public web applications using a verified domain name rather than a bare IP address."
        })
    except ValueError:
        pass

    # Check URL length
    if len(final_url) > 120:
        findings.append({
            "category": "URL",
            "title": "Excessively Long URL",
            "severity": "low",
            "evidence": f"URL length is {len(final_url)} characters.",
            "remediation": "Keep URLs concise and avoid embedding sensitive tokens or state in query strings."
        })

    # Check punycode / IDN homograph indicator
    if "xn--" in hostname:
        findings.append({
            "category": "URL",
            "title": "Internationalized Domain (Punycode) Detected",
            "severity": "medium",
            "evidence": f"Hostname contains punycode label: {hostname}.",
            "remediation": "Verify domain ownership carefully; punycode can sometimes be used in homograph lookalike attacks."
        })

    # Excessive subdomains
    subdomain_count = max(0, len(hostname.split(".")) - 2) if not uses_ip else 0
    if subdomain_count >= 4:
        findings.append({
            "category": "URL",
            "title": "High Subdomain Nesting",
            "severity": "low",
            "evidence": f"Detected {subdomain_count} subdomain levels in '{hostname}'.",
            "remediation": "Simplify domain hierarchy and ensure unused subdomains are decommissioned to avoid takeover risks."
        })

    # Keyword check in hostname/path (informational)
    matched_keywords = sorted({kw for kw in SUSPICIOUS_KEYWORDS if re.search(rf"\b{kw}\b", f"{hostname}{parsed.path}".lower())})
    if matched_keywords:
        findings.append({
            "category": "URL",
            "title": "Sensitive Keywords in URL Structure",
            "severity": "info",
            "evidence": f"Found keywords: {', '.join(matched_keywords)}.",
            "remediation": "Confirm the domain is authentic when sensitive terms appear in login or verification URLs."
        })

    # Excessive redirects
    if redirect_count >= 3:
        findings.append({
            "category": "URL",
            "title": "Multiple HTTP Redirects",
            "severity": "low",
            "evidence": f"Request followed {redirect_count} redirects from {url} to {final_url}.",
            "remediation": "Reduce redirect chains to improve performance and minimize unintended exposure across hops."
        })

    return {
        "submitted_url": url,
        "final_url": final_url,
        "scheme": parsed.scheme,
        "hostname": hostname,
        "is_https": is_https,
        "uses_ip": uses_ip,
        "url_length": len(final_url),
        "redirect_count": redirect_count,
        "findings": findings,
    }
