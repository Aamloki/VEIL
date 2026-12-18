from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup


def analyze_content(html_content: str, final_url: str, is_https: bool) -> dict:
    """
    Passively inspects HTML structure for mixed content, insecure forms,
    hidden iframes, meta-refresh redirects, and external script SRI hygiene.
    """
    findings = []
    stats = {
        "external_scripts": 0,
        "sri_protected_scripts": 0,
        "forms_count": 0,
        "has_password_form": False,
        "mixed_content_count": 0,
    }

    if not html_content:
        return {**stats, "findings": findings}

    soup = BeautifulSoup(html_content, "html.parser")
    base_host = (urlparse(final_url).hostname or "").lower()

    # Mixed content checks on HTTPS pages
    mixed_active = []
    mixed_passive = []
    if is_https:
        for tag, attr, is_active in (
            ("script", "src", True),
            ("iframe", "src", True),
            ("link", "href", False),
            ("img", "src", False),
        ):
            for el in soup.find_all(tag):
                val = (el.get(attr) or "").strip()
                if val.lower().startswith("http://"):
                    if is_active:
                        mixed_active.append(val[:100])
                    else:
                        mixed_passive.append(val[:100])

    stats["mixed_content_count"] = len(mixed_active) + len(mixed_passive)
    if mixed_active:
        findings.append({
            "category": "Content",
            "title": "Active Mixed Content Over HTTP",
            "severity": "high",
            "evidence": f"Found {len(mixed_active)} active HTTP resource(s) (e.g. {mixed_active[0]}).",
            "remediation": "Serve all scripts and frames over HTTPS to prevent tampering on HTTPS pages."
        })
    elif mixed_passive:
        findings.append({
            "category": "Content",
            "title": "Passive Mixed Content Over HTTP",
            "severity": "low",
            "evidence": f"Found {len(mixed_passive)} HTTP asset(s) (e.g. {mixed_passive[0]}).",
            "remediation": "Upgrade all linked images and stylesheets to HTTPS."
        })

    # External script & SRI inspection
    external_hosts = set()
    for script in soup.find_all("script", src=True):
        src = script["src"].strip()
        resolved = urljoin(final_url, src)
        script_host = (urlparse(resolved).hostname or "").lower()
        if script_host and script_host != base_host:
            stats["external_scripts"] += 1
            external_hosts.add(script_host)
            if script.get("integrity"):
                stats["sri_protected_scripts"] += 1

    unprotected_ext = stats["external_scripts"] - stats["sri_protected_scripts"]
    if unprotected_ext >= 4:
        findings.append({
            "category": "Content",
            "title": "Third-Party Scripts Without Subresource Integrity (SRI)",
            "severity": "low",
            "evidence": f"{unprotected_ext} of {stats['external_scripts']} external scripts lack an 'integrity' attribute.",
            "remediation": "Add Subresource Integrity (SRI) hashes to static third-party scripts where feasible."
        })

    # Forms & credential collection checks
    forms = soup.find_all("form")
    stats["forms_count"] = len(forms)
    for form in forms:
        has_pw = bool(form.find("input", attrs={"type": lambda v: v and v.lower() == "password"}))
        if has_pw:
            stats["has_password_form"] = True
        action = (form.get("action") or "").strip()
        resolved_action = urljoin(final_url, action) if action else final_url
        action_parsed = urlparse(resolved_action)

        if action_parsed.scheme.lower() == "http":
            findings.append({
                "category": "Content",
                "title": "Credential/Form Submission Over Unencrypted HTTP" if has_pw else "HTML Form Submits Over HTTP",
                "severity": "critical" if has_pw else "medium",
                "evidence": f"Form action targets '{resolved_action[:120]}'.",
                "remediation": "Ensure all form actions use HTTPS so submitted data cannot be intercepted in transit."
            })
            break
        if has_pw and action_parsed.hostname and action_parsed.hostname.lower() != base_host:
            findings.append({
                "category": "Content",
                "title": "Login Form Submits to External Domain",
                "severity": "medium",
                "evidence": f"Password form submits to '{action_parsed.hostname}' from '{base_host}'.",
                "remediation": "Verify whether cross-domain authentication is an expected SSO provider or a phishing risk."
            })
            break

    # Meta refresh redirect
    meta_refresh = soup.find("meta", attrs={"http-equiv": lambda v: v and v.lower() == "refresh"})
    if meta_refresh and meta_refresh.get("content"):
        findings.append({
            "category": "Content",
            "title": "HTML Meta-Refresh Redirect Detected",
            "severity": "info",
            "evidence": f"Meta refresh content: '{meta_refresh['content'][:100]}'.",
            "remediation": "Prefer server-side HTTP 301/302 redirects over client-side meta-refresh tags."
        })

    # Hidden zero-size iframes
    for frame in soup.find_all("iframe"):
        style = (frame.get("style") or "").replace(" ", "").lower()
        w = str(frame.get("width") or "").strip()
        h = str(frame.get("height") or "").strip()
        if "display:none" in style or "visibility:hidden" in style or (w in {"0", "0px"} and h in {"0", "0px"}):
            findings.append({
                "category": "Content",
                "title": "Hidden Iframe Element Detected",
                "severity": "medium",
                "evidence": f"Hidden iframe targeting '{(frame.get('src') or 'inline')[:100]}'.",
                "remediation": "Audit hidden iframes to confirm they belong to legitimate analytics and not injected frames."
            })
            break

    return {**stats, "findings": findings}
