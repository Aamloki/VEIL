import re
from email.utils import parseaddr
from urllib.parse import urlparse

from analysis.risk_engine import assess_risk

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc"
}

RISKY_TLDS = {".zip", ".mov", ".top", ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".click", ".loan"}

FREE_WEBMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
    "aol.com", "proton.me", "protonmail.com", "icloud.com", "mail.com"
}

URGENCY_PATTERNS = [
    (r"\b(urgent|immediate action|act now|within 24 hours|expires? today|final notice|last warning)\b", "Urgent / Time-Pressure Language"),
    (r"\b(account (?:has been )?(?:suspended|locked|compromised|disabled|restricted)|unauthorized (?:login|access|activity))\b", "Account Suspension / Compromise Scare"),
    (r"\b(verify (?:your )?(?:account|identity|password|credentials|wallet)|confirm (?:your )?(?:details|billing|payment))\b", "Credential / Identity Verification Lure"),
    (r"\b(wire transfer|gift card|crypto(?:currency)?|bitcoin|invoice overdue|bank details updated)\b", "Financial / BEC Payment Request"),
]

DANGEROUS_ATTACHMENTS = (
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".hta", ".iso", ".img", ".lnk", ".docm", ".xlsm", ".pptm", ".ps1"
)

BRAND_KEYWORDS = (
    "paypal", "microsoft", "apple", "google", "amazon", "netflix", "chase",
    "bank of america", "wells fargo", "irs", "dhl", "fedex", "ups", "github", "dropbox"
)


def _extract_domain(addr: str) -> tuple[str, str]:
    display_name, email_addr = parseaddr(addr or "")
    email_addr = email_addr.strip().lower()
    domain = email_addr.split("@", 1)[1] if "@" in email_addr else ""
    return display_name.strip(), domain


def analyze_email(sender: str, reply_to: str, subject: str, raw_headers: str, body: str) -> dict:
    """
    Passively inspects email headers, sender metadata, and message body for
    phishing, spoofing, BEC, authentication failures, and malicious links.
    """
    findings = []
    passed_checks = 0
    combined_text = f"{subject or ''}\n{body or ''}"
    combined_lower = combined_text.lower()

    sender_name, sender_domain = _extract_domain(sender)
    _, reply_domain = _extract_domain(reply_to)

    # 1. Sender & Spoofing Checks
    if sender_domain:
        if any(sender_domain.endswith(tld) for tld in RISKY_TLDS):
            findings.append({
                "category": "Sender",
                "title": "High-Risk Sender Top-Level Domain",
                "severity": "medium",
                "evidence": f"Sender domain '{sender_domain}' uses a TLD frequently abused in phishing.",
                "remediation": "Verify the sender through an independent, trusted channel before interacting."
            })
        if "xn--" in sender_domain:
            findings.append({
                "category": "Sender",
                "title": "Punycode / Homograph Sender Domain",
                "severity": "high",
                "evidence": f"Sender domain '{sender_domain}' contains internationalized punycode ('xn--').",
                "remediation": "Inspect the sender domain character-by-character for brand impersonation."
            })

        # Display-name brand spoofing check
        sender_name_lower = sender_name.lower()
        for brand in BRAND_KEYWORDS:
            compact_brand = brand.replace(" ", "")
            if brand in sender_name_lower and compact_brand not in sender_domain:
                findings.append({
                    "category": "Sender",
                    "title": f"Display-Name Brand Mismatch ('{brand.title()}')",
                    "severity": "high",
                    "evidence": f"Display name '{sender_name}' references '{brand}' while email domain is '{sender_domain}'.",
                    "remediation": "Treat as potential brand impersonation; official notices come from the brand's verified domain."
                })
                break

        if sender_domain in FREE_WEBMAIL_DOMAINS and any(
            role in (sender or "").lower() for role in ("support", "security", "billing", "admin", "helpdesk", "verify")
        ):
            findings.append({
                "category": "Sender",
                "title": "Role/Support Account Using Free Webmail",
                "severity": "medium",
                "evidence": f"Official-sounding sender '{sender}' originates from '{sender_domain}'.",
                "remediation": "Legitimate organizations rarely send security or billing alerts from free webmail providers."
            })

    if sender_domain and reply_domain and sender_domain != reply_domain:
        findings.append({
            "category": "Sender",
            "title": "Reply-To Domain Mismatch",
            "severity": "high",
            "evidence": f"From domain '{sender_domain}' differs from Reply-To domain '{reply_domain}'.",
            "remediation": "Do not reply directly; Reply-To mismatches are a common Business Email Compromise (BEC) tactic."
        })

    # 2. Email Authentication Headers (SPF / DKIM / DMARC)
    auth_checks = {"spf": "Not Provided", "dkim": "Not Provided", "dmarc": "Not Provided"}
    headers_lower = (raw_headers or "").lower()
    if headers_lower.strip():
        for proto in ("spf", "dkim", "dmarc"):
            m = re.search(rf"{proto}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)", headers_lower)
            if m:
                result = m.group(1)
                auth_checks[proto] = result.upper()
                if result in {"fail", "softfail", "permerror"}:
                    findings.append({
                        "category": "Authentication",
                        "title": f"{proto.upper()} Verification Failed ({result})",
                        "severity": "high",
                        "evidence": f"Header reports '{proto}={result}'.",
                        "remediation": f"Quarantine or treat message as untrusted because {proto.upper()} validation failed."
                    })
                elif result == "pass":
                    passed_checks += 1

    # 3. Social Engineering & Urgency Indicators
    matched_lures = []
    for pattern, label in URGENCY_PATTERNS:
        m = re.search(pattern, combined_lower)
        if m:
            matched_lures.append((label, m.group(0)))

    if matched_lures:
        severity = "high" if len(matched_lures) >= 2 else "medium"
        findings.append({
            "category": "Phishing Lures",
            "title": f"Social Engineering Indicators ({len(matched_lures)} pattern(s))",
            "severity": severity,
            "evidence": "; ".join(f"{lbl}: '{phrase}'" for lbl, phrase in matched_lures),
            "remediation": "Never act on urgent account or payment demands via email links; navigate to the service manually."
        })

    # 4. Embedded URLs & Link Mismatch Inspection
    extracted_urls = sorted(set(re.findall(r"https?://[^\s<>\"')]+", body or "", flags=re.IGNORECASE)))
    # Check HTML anchor mismatches: <a href="URL">visible text</a>
    anchor_matches = re.findall(
        r"<a\s+[^>]*href=[\"'](https?://[^\"']+)[\"'][^>]*>(.*?)</a>",
        body or "",
        flags=re.IGNORECASE | re.DOTALL,
    )
    for href, inner in anchor_matches:
        visible_text = re.sub(r"<[^>]+>", "", inner).strip()
        visible_url_match = re.search(r"https?://[^\s<>\"')]+", visible_text, flags=re.IGNORECASE)
        if visible_url_match:
            vis_host = (urlparse(visible_url_match.group(0)).hostname or "").lower()
            href_host = (urlparse(href).hostname or "").lower()
            if vis_host and href_host and vis_host != href_host:
                findings.append({
                    "category": "Links",
                    "title": "Deceptive Hyperlink Text Mismatch",
                    "severity": "critical",
                    "evidence": f"Link displays '{vis_host}' but actually points to '{href_host}'.",
                    "remediation": "Do not click mismatched hyperlinks; this is a strong indicator of credential phishing."
                })
                break

    http_links = []
    shortened_links = []
    ip_links = []
    punycode_links = []

    for link in extracted_urls:
        parsed = urlparse(link)
        host = (parsed.hostname or "").lower()
        if parsed.scheme.lower() == "http":
            http_links.append(link)
        if host in URL_SHORTENERS:
            shortened_links.append(link)
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            ip_links.append(link)
        if "xn--" in host:
            punycode_links.append(link)

    if ip_links:
        findings.append({
            "category": "Links",
            "title": "Direct IP Address Link in Email",
            "severity": "high",
            "evidence": f"Email contains raw IP URL: {ip_links[0]}",
            "remediation": "Legitimate services rarely send login or verification links using bare IP addresses."
        })
    if punycode_links:
        findings.append({
            "category": "Links",
            "title": "Punycode Lookalike Domain Link",
            "severity": "high",
            "evidence": f"Email contains internationalized punycode URL: {punycode_links[0]}",
            "remediation": "Verify the exact destination domain before opening."
        })
    if shortened_links:
        findings.append({
            "category": "Links",
            "title": "Obfuscated / Shortened URL Detected",
            "severity": "medium",
            "evidence": f"Shortened URL hides true destination: {shortened_links[0]}",
            "remediation": "Expand shortened links in a safe previewer before clicking."
        })
    if http_links:
        findings.append({
            "category": "Links",
            "title": "Unencrypted HTTP Link(s) in Email",
            "severity": "low",
            "evidence": f"Found {len(http_links)} non-HTTPS link(s), e.g. {http_links[0][:90]}.",
            "remediation": "Avoid submitting credentials or sensitive data over plain HTTP links."
        })

    # 5. Dangerous Attachment Mentions
    found_exts = [ext for ext in DANGEROUS_ATTACHMENTS if re.search(rf"\b[\w.-]+{re.escape(ext)}\b", combined_lower)]
    if found_exts:
        findings.append({
            "category": "Attachments",
            "title": "High-Risk Attachment Extension Referenced",
            "severity": "high",
            "evidence": f"Detected risky file extension(s): {', '.join(sorted(set(found_exts)))}.",
            "remediation": "Never open executable, script, disk-image, or macro-enabled email attachments from unverified senders."
        })

    if not findings:
        passed_checks += 3

    risk = assess_risk(findings, passed_checks=passed_checks)

    return {
        "sender": sender or "Not provided",
        "sender_domain": sender_domain or "Unknown",
        "reply_to_domain": reply_domain or None,
        "subject": subject or "(No subject)",
        "auth_checks": auth_checks,
        "extracted_urls": extracted_urls[:20],
        "risk": risk,
    }
