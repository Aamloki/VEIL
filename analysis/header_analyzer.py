import re

SECURITY_HEADERS = [
    {
        "name": "Strict-Transport-Security",
        "severity": "high",
        "title": "Missing HSTS Header",
        "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' over HTTPS."
    },
    {
        "name": "Content-Security-Policy",
        "severity": "high",
        "title": "Missing Content-Security-Policy (CSP)",
        "remediation": "Define a strict Content-Security-Policy header to restrict script, style, and frame sources."
    },
    {
        "name": "X-Content-Type-Options",
        "severity": "medium",
        "title": "Missing X-Content-Type-Options Header",
        "remediation": "Set 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing."
    },
    {
        "name": "X-Frame-Options",
        "severity": "medium",
        "title": "Missing Clickjacking Protection (X-Frame-Options)",
        "remediation": "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN', or use CSP frame-ancestors."
    },
    {
        "name": "Referrer-Policy",
        "severity": "low",
        "title": "Missing Referrer-Policy Header",
        "remediation": "Set 'Referrer-Policy: strict-origin-when-cross-origin' to limit referrer leakage."
    },
    {
        "name": "Permissions-Policy",
        "severity": "low",
        "title": "Missing Permissions-Policy Header",
        "remediation": "Add a Permissions-Policy header to disable unnecessary browser APIs (camera, microphone, geolocation)."
    },
]


def analyze_headers(headers: dict, is_https: bool) -> dict:
    lower_headers = {k.lower(): v for k, v in headers.items()}
    present = {}
    missing = []
    findings = []

    csp_val = lower_headers.get("content-security-policy", "")
    csp_lower = csp_val.lower()
    has_csp_frame_ancestors = "frame-ancestors" in csp_lower

    for spec in SECURITY_HEADERS:
        key = spec["name"].lower()
        val = lower_headers.get(key)
        if val:
            present[spec["name"]] = val
            val_lower = val.lower()

            if key == "x-content-type-options" and val.strip().lower() != "nosniff":
                findings.append({
                    "category": "Headers",
                    "title": "Weak X-Content-Type-Options Value",
                    "severity": "low",
                    "evidence": f"Header value is '{val}'.",
                    "remediation": "Set 'X-Content-Type-Options' strictly to 'nosniff'."
                })

            if key == "strict-transport-security":
                m = re.search(r"max-age\s*=\s*(\d+)", val_lower)
                if not m or int(m.group(1)) < 15552000:
                    findings.append({
                        "category": "Headers",
                        "title": "Weak HSTS max-age (< 180 days)",
                        "severity": "low",
                        "evidence": f"Strict-Transport-Security is '{val}'.",
                        "remediation": "Set HSTS max-age to at least 31536000 (1 year) with includeSubDomains."
                    })

            if key == "content-security-policy":
                has_nonce_or_hash = any(tok in val_lower for tok in ("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
                if "'unsafe-inline'" in val_lower:
                    if has_nonce_or_hash:
                        findings.append({
                            "category": "Headers",
                            "title": "CSP Legacy Fallback ('unsafe-inline' with Nonce/Hash)",
                            "severity": "info",
                            "evidence": "CSP includes 'unsafe-inline' alongside cryptographic nonces/hashes (ignored by modern browsers).",
                            "remediation": "Optionally drop 'unsafe-inline' if legacy browser support is no longer required."
                        })
                    else:
                        findings.append({
                            "category": "Headers",
                            "title": "Permissive CSP Directive ('unsafe-inline')",
                            "severity": "medium",
                            "evidence": "Content-Security-Policy allows 'unsafe-inline' without nonces or hashes.",
                            "remediation": "Replace 'unsafe-inline' with cryptographic nonces or SHA-256 hashes."
                        })
                if "'unsafe-eval'" in val_lower:
                    findings.append({
                        "category": "Headers",
                        "title": "CSP Allows 'unsafe-eval'",
                        "severity": "low",
                        "evidence": "Content-Security-Policy includes 'unsafe-eval'.",
                        "remediation": "Remove 'unsafe-eval' to prevent dynamic JavaScript code evaluation."
                    })
                if re.search(r"(?:script-src|default-src)\s+[^;]*\s\*(\s|;|$)", val_lower):
                    findings.append({
                        "category": "Headers",
                        "title": "Wildcard Source (*) in CSP",
                        "severity": "medium",
                        "evidence": "CSP script-src or default-src permits wildcard '*' origin.",
                        "remediation": "Restrict CSP sources to explicit trusted origins."
                    })
        else:
            if key == "strict-transport-security" and not is_https:
                missing.append(spec["name"])
                continue
            if key == "x-frame-options" and has_csp_frame_ancestors:
                present["X-Frame-Options (via CSP frame-ancestors)"] = "Protected by CSP"
                continue
            missing.append(spec["name"])
            findings.append({
                "category": "Headers",
                "title": spec["title"],
                "severity": spec["severity"],
                "evidence": f"Header '{spec['name']}' was not present in the HTTP response.",
                "remediation": spec["remediation"]
            })

    # Additional modern cross-origin isolation header check (informational)
    if "cross-origin-opener-policy" in lower_headers:
        present["Cross-Origin-Opener-Policy"] = lower_headers["cross-origin-opener-policy"]

    # Information disclosure headers
    for leak_header in ("server", "x-powered-by", "x-aspnet-version"):
        if leak_header in lower_headers:
            findings.append({
                "category": "Headers",
                "title": f"Server/Stack Banner Exposed ({leak_header})",
                "severity": "info",
                "evidence": f"{leak_header}: {lower_headers[leak_header]}",
                "remediation": f"Suppress or generalize the '{leak_header}' header to reduce reconnaissance exposure."
            })

    return {
        "present_count": len(present),
        "missing_count": len(missing),
        "present": present,
        "missing": missing,
        "findings": findings,
    }
