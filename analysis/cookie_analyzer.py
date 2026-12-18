from http.cookies import SimpleCookie

SENSITIVE_COOKIE_HINTS = ("sess", "sid", "auth", "token", "jwt", "login", "user", "account", "csrf", "xsrf", "id")


def analyze_cookies(raw_set_cookie_headers: list[str], is_https: bool) -> dict:
    cookies_summary = []
    findings = []

    missing_secure_names = []
    missing_httponly_sensitive = []
    missing_httponly_other = []
    missing_samesite_names = []
    insecure_samesite_none = []

    for raw in raw_set_cookie_headers:
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            continue

        for name, morsel in jar.items():
            raw_lower = raw.lower()
            has_secure = bool(morsel["secure"]) or "; secure" in raw_lower
            has_httponly = bool(morsel["httponly"]) or "; httponly" in raw_lower
            samesite = (morsel["samesite"] or "").strip()

            cookies_summary.append({
                "name": name,
                "secure": has_secure,
                "httponly": has_httponly,
                "samesite": samesite or "Not Set",
            })

            if is_https and not has_secure:
                missing_secure_names.append(name)

            if samesite.lower() == "none" and not has_secure:
                insecure_samesite_none.append(name)

            if not has_httponly:
                if any(hint in name.lower() for hint in SENSITIVE_COOKIE_HINTS):
                    missing_httponly_sensitive.append(name)
                else:
                    missing_httponly_other.append(name)

            if not samesite:
                missing_samesite_names.append(name)

    if insecure_samesite_none:
        findings.append({
            "category": "Cookies",
            "title": "SameSite=None Without Secure Flag",
            "severity": "medium",
            "evidence": f"Cookie(s) {', '.join(insecure_samesite_none)} set SameSite=None without Secure.",
            "remediation": "Browsers reject SameSite=None cookies unless Secure is also set over HTTPS."
        })

    if missing_secure_names:
        findings.append({
            "category": "Cookies",
            "title": f"Cookie(s) Missing Secure Flag ({len(missing_secure_names)})",
            "severity": "medium",
            "evidence": f"Set-Cookie missing Secure on: {', '.join(missing_secure_names[:5])}.",
            "remediation": "Add the 'Secure' attribute so cookies are only transmitted over HTTPS."
        })

    if missing_httponly_sensitive:
        findings.append({
            "category": "Cookies",
            "title": f"Session/Auth Cookie(s) Missing HttpOnly ({len(missing_httponly_sensitive)})",
            "severity": "medium",
            "evidence": f"Sensitive-looking cookie(s) without HttpOnly: {', '.join(missing_httponly_sensitive[:5])}.",
            "remediation": "Add 'HttpOnly' to session and authentication cookies to prevent XSS theft."
        })
    elif missing_httponly_other:
        findings.append({
            "category": "Cookies",
            "title": f"Non-Session Cookie(s) Without HttpOnly ({len(missing_httponly_other)})",
            "severity": "info",
            "evidence": f"Cookie(s) readable by client scripts: {', '.join(missing_httponly_other[:5])}.",
            "remediation": "Add 'HttpOnly' unless client-side JavaScript explicitly needs to read the cookie."
        })

    if missing_samesite_names:
        findings.append({
            "category": "Cookies",
            "title": f"Cookie(s) Missing SameSite Attribute ({len(missing_samesite_names)})",
            "severity": "low",
            "evidence": f"SameSite omitted on: {', '.join(missing_samesite_names[:5])}.",
            "remediation": "Set 'SameSite=Lax' or 'SameSite=Strict' to mitigate CSRF attacks."
        })

    return {
        "total_cookies": len(cookies_summary),
        "cookies": cookies_summary,
        "findings": findings,
    }
