import ipaddress
import math
import re
from urllib.parse import parse_qsl, unquote, urlparse

STACK_SNIPPETS = {
    "nginx": (
        'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
        'add_header Content-Security-Policy "default-src \'self\'; frame-ancestors \'none\'; object-src \'none\'" always;\n'
        'add_header X-Content-Type-Options "nosniff" always;\n'
        'add_header X-Frame-Options "DENY" always;\n'
        'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n'
        'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;'
    ),
    "apache": (
        'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"\n'
        'Header always set Content-Security-Policy "default-src \'self\'; frame-ancestors \'none\'; object-src \'none\'"\n'
        'Header always set X-Content-Type-Options "nosniff"\n'
        'Header always set X-Frame-Options "DENY"\n'
        'Header always set Referrer-Policy "strict-origin-when-cross-origin"\n'
        'Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"'
    ),
    "flask": (
        '@app.after_request\n'
        'def add_security_headers(response):\n'
        '    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"\n'
        '    response.headers["Content-Security-Policy"] = "default-src \'self\'; frame-ancestors \'none\'"\n'
        '    response.headers["X-Content-Type-Options"] = "nosniff"\n'
        '    response.headers["X-Frame-Options"] = "DENY"\n'
        '    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"\n'
        '    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"\n'
        '    return response'
    ),
    "express": (
        'app.use((req, res, next) => {\n'
        '  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");\n'
        '  res.setHeader("Content-Security-Policy", "default-src \'self\'; frame-ancestors \'none\'");\n'
        '  res.setHeader("X-Content-Type-Options", "nosniff");\n'
        '  res.setHeader("X-Frame-Options", "DENY");\n'
        '  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");\n'
        '  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");\n'
        '  next();\n'
        '});'
    ),
}

COMMON_WEAK_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "admin", "letmein",
    "welcome", "monkey", "dragon", "baseball", "football", "iloveyou",
    "passw0rd", "abc123", "111111", "123123", "root", "toor",
}


def get_header_snippet(stack: str) -> dict:
    key = (stack or "nginx").strip().lower()
    if key not in STACK_SNIPPETS:
        key = "nginx"
    return {"stack": key, "snippet": STACK_SNIPPETS[key], "available_stacks": list(STACK_SNIPPETS.keys())}


def decode_link_anatomy(raw_url: str) -> dict:
    """
    Dissects a URL offline using Python's URL parser and IDNA codec to expose
    userinfo '@' spoofing, punycode Unicode lookalikes, non-standard ports, and query traps.
    """
    text = (raw_url or "").strip()
    if not text:
        raise ValueError("Please enter a link to decode.")

    candidate = text if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text) else f"https://{text}"
    parsed = urlparse(candidate)
    if not parsed.hostname:
        raise ValueError("Could not identify a valid hostname in that URL.")

    hostname = parsed.hostname.lower()
    try:
        unicode_host = hostname.encode("ascii").decode("idna")
    except Exception:
        unicode_host = hostname

    is_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        pass

    parts = hostname.split(".")
    if is_ip:
        reg_domain = hostname
        subdomain = "(raw IP)"
        tld = "N/A"
    else:
        tld = f".{parts[-1]}" if len(parts) > 1 else "N/A"
        reg_domain = ".".join(parts[-2:]) if len(parts) >= 2 else hostname
        subdomain = ".".join(parts[:-2]) if len(parts) > 2 else "(none)"

    try:
        port = parsed.port
    except ValueError:
        port = None

    warnings = []
    if parsed.username or parsed.password:
        warnings.append(
            "Embedded credentials ('@') detected! Browsers ignore everything before '@' and route to the true host after '@'."
        )
    if "xn--" in hostname:
        warnings.append(
            f"Punycode ('xn--') detected — decodes to Unicode '{unicode_host}'. Inspect carefully for homograph lookalike spoofing."
        )
    if parsed.scheme.lower() == "http":
        warnings.append("Unencrypted HTTP scheme — traffic and credentials can be intercepted in transit.")
    if is_ip:
        warnings.append("Bare IP address used instead of a domain name.")
    if port is not None and port not in {80, 443}:
        warnings.append(f"Non-standard port :{port} specified.")

    query_params = [{"key": k, "value": unquote(v)} for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
    for param in query_params:
        if re.search(r"https?://", param["value"], flags=re.IGNORECASE):
            warnings.append(f"Open-redirect / nested URL inside query parameter '{param['key']}': {param['value'][:100]}")

    return {
        "input_url": text,
        "scheme": parsed.scheme.upper(),
        "hostname": hostname,
        "unicode_hostname": unicode_host,
        "registered_domain": reg_domain,
        "subdomain": subdomain,
        "tld": tld,
        "port": str(port) if port else ("443 (default)" if parsed.scheme.lower() == "https" else "80 (default)"),
        "path": parsed.path or "/",
        "userinfo": parsed.username or None,
        "query_params": query_params,
        "warnings": warnings,
    }


def audit_password_strength(password: str) -> dict:
    """
    Evaluates password strength using pool entropy, Shannon entropy, and pattern checks.
    Never logs or persists the submitted string.
    """
    if not isinstance(password, str) or not password:
        raise ValueError("Enter a password to evaluate.")

    length = len(password)
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 32

    pool_bits = round(length * math.log2(max(pool, 1)))

    # Shannon entropy adjusts for repeated characters
    freq = {ch: password.count(ch) for ch in set(password)}
    shannon_per_char = -sum((c / length) * math.log2(c / length) for c in freq.values())
    shannon_bits = round(shannon_per_char * length)

    effective_bits = min(pool_bits, max(shannon_bits + 12, round(pool_bits * 0.85)))

    tips = []
    lower = password.lower()
    if lower in COMMON_WEAK_PASSWORDS:
        effective_bits = min(effective_bits, 12)
        tips.append("Matches an extremely common breached password—never use this.")
    if length < 12:
        tips.append("Use at least 12–16 characters (or a 4-word passphrase).")
    if not (re.search(r"[A-Z]", password) and re.search(r"[a-z]", password)):
        tips.append("Mix uppercase and lowercase letters.")
    if not re.search(r"[0-9]", password):
        tips.append("Include digits or random words.")
    if not re.search(r"[^a-zA-Z0-9]", password):
        tips.append("Add symbols or spaces between passphrase words.")
    if re.search(r"(1234|abcd|qwerty|admin|password)", lower):
        effective_bits = max(8, effective_bits - 15)
        tips.append("Avoid keyboard sequences or predictable dictionary substrings.")

    if effective_bits >= 75:
        rating, tier = "Strong (Resists offline cracking)", "ok"
    elif effective_bits >= 52:
        rating, tier = "Moderate (Good — lengthen to 14+ chars)", "low"
    elif effective_bits >= 32:
        rating, tier = "Weak (Vulnerable to fast brute-force)", "medium"
    else:
        rating, tier = "Very Weak (Trivially cracked)", "critical"

    if not tips:
        tips.append("Strong entropy! Store uniquely in a password manager and enable MFA / passkeys.")

    return {
        "length": length,
        "entropy_bits": effective_bits,
        "shannon_bits": shannon_bits,
        "percent": min(100, round((effective_bits / 85) * 100)),
        "rating": rating,
        "tier": tier,
        "tips": tips,
    }
