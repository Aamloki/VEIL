import re
from urllib.parse import urlparse

from analysis.risk_engine import assess_risk

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc"
}

RISKY_TLDS = {".zip", ".mov", ".top", ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".click", ".loan"}

DANGEROUS_EXTENSIONS = (
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".hta", ".iso", ".img", ".lnk", ".docm", ".xlsm", ".pptm", ".ps1", ".apk"
)

SCAM_PATTERNS = [
    (r"\b(urgent|immediate action|act now|within 24 hours|expires? today|final notice|last warning)\b", "Urgent / Time-Pressure Language"),
    (r"\b(account (?:has been )?(?:suspended|locked|compromised|disabled|restricted)|unauthorized (?:login|access|activity))\b", "Account Suspension / Compromise Scare"),
    (r"\b(verify (?:your )?(?:account|identity|password|credentials|kyc|wallet)|confirm (?:your )?(?:details|billing|payment|pin)|share (?:your )?otp)\b", "Credential / OTP / KYC Theft Lure"),
    (r"\b(wire transfer|gift card|seed phrase|recovery phrase|crypto(?:currency)?|bitcoin|customs fee|claim your prize|lottery)\b", "Financial / Crypto / Prize Scam Lure"),
]

SCRIPT_PATTERNS = [
    (r"(?:powershell(?:\.exe)?\s+.*-(?:enc|encodedcommand|w\s+hidden)|invoke-expression|\biex\s*\()", "Encoded / Obfuscated PowerShell Execution", "critical"),
    (r"(?:curl|wget)\s+https?://[^\n]+\|\s*(?:ba)?sh\b", "Remote Pipe-to-Shell Download Pattern", "critical"),
    (r"\b(?:eval\s*\(\s*atob\(|document\.write\s*\(\s*unescape\(|fromcharcode\s*\()", "Obfuscated JavaScript Execution Pattern", "high"),
    (r"\b(?:mshta|certutil\s+-urlcache|rundll32|regsvr32)\b", "Living-off-the-Land Binary (LOLBin) Command", "high"),
]

SECRET_PATTERNS = [
    (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private Key Material Exposed"),
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS Access Key ID Exposed"),
    (r"\bghp_[A-Za-z0-9]{20,}\b", "GitHub Personal Access Token Exposed"),
    (r"\bsk-(?:live|test|proj)?[A-Za-z0-9_-]{20,}\b", "API Secret Key Pattern Exposed"),
]


def inspect_social_engineering(text: str, category: str = "Scam Lures") -> list[dict]:
    """Detects urgency, compromise scares, credential/OTP lures, and financial scam patterns."""
    lower = (text or "").lower()
    matched = []
    for pattern, label in SCAM_PATTERNS:
        m = re.search(pattern, lower)
        if m:
            matched.append((label, m.group(0)))

    if not matched:
        return []

    severity = "high" if len(matched) >= 2 else "medium"
    return [{
        "category": category,
        "title": f"Social Engineering / Scam Indicators ({len(matched)} pattern(s))",
        "severity": severity,
        "evidence": "; ".join(f"{lbl}: '{phrase}'" for lbl, phrase in matched),
        "remediation": "Do not act on urgent demands, OTP requests, or unexpected payment links; verify independently."
    }]


def inspect_embedded_urls(urls: list[str], category: str = "Links") -> list[dict]:
    """Evaluates extracted HTTP/HTTPS URLs for phishing, obfuscation, and transport risks."""
    findings = []
    http_links = []
    shortened_links = []
    ip_links = []
    punycode_links = []
    risky_tld_links = []
    userinfo_links = []

    for link in urls:
        parsed = urlparse(link)
        host = (parsed.hostname or "").lower()
        if parsed.username or parsed.password:
            userinfo_links.append(link)
        if parsed.scheme.lower() == "http":
            http_links.append(link)
        if host in URL_SHORTENERS:
            shortened_links.append(link)
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            ip_links.append(link)
        if "xn--" in host:
            punycode_links.append(link)
        if any(host.endswith(tld) for tld in RISKY_TLDS):
            risky_tld_links.append(link)

    if userinfo_links:
        findings.append({
            "category": category,
            "title": "Embedded Credentials (@ Spoofing) in URL",
            "severity": "critical",
            "evidence": f"URL uses '@' userinfo masking true host: {userinfo_links[0][:100]}",
            "remediation": "Do not click links containing '@' before the domain."
        })
    if ip_links:
        findings.append({
            "category": category,
            "title": "Direct IP Address Link Detected",
            "severity": "high",
            "evidence": f"Raw IP URL found: {ip_links[0][:100]}",
            "remediation": "Legitimate services rarely send verification links using bare IP addresses."
        })
    if punycode_links:
        findings.append({
            "category": category,
            "title": "Punycode Lookalike Domain Link",
            "severity": "high",
            "evidence": f"Internationalized punycode URL: {punycode_links[0][:100]}",
            "remediation": "Verify the exact destination domain before opening."
        })
    if shortened_links:
        findings.append({
            "category": category,
            "title": "Obfuscated / Shortened URL Detected",
            "severity": "medium",
            "evidence": f"Shortened URL hides true destination: {shortened_links[0][:100]}",
            "remediation": "Inspect or expand shortened links before opening."
        })
    if risky_tld_links:
        findings.append({
            "category": category,
            "title": "High-Risk Top-Level Domain in Link",
            "severity": "medium",
            "evidence": f"Link uses TLD frequently abused in phishing: {risky_tld_links[0][:100]}",
            "remediation": "Verify domain ownership carefully before trusting this link."
        })
    if http_links:
        findings.append({
            "category": category,
            "title": "Unencrypted HTTP Link(s) Detected",
            "severity": "low",
            "evidence": f"Found {len(http_links)} non-HTTPS link(s), e.g. {http_links[0][:90]}.",
            "remediation": "Avoid submitting credentials or sensitive data over plain HTTP links."
        })
    return findings


def analyze_text(raw_text: str) -> dict:
    """
    Inspects pasted messages, SMS/chat texts, or code snippets for phishing lures,
    malicious links, dangerous shell/script patterns, risky file mentions, and leaked secrets.
    """
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("Please enter text or a message to scan.")

    findings = []
    passed_checks = 0
    lower = text.lower()

    # 1. Social engineering & scam lures
    scam_findings = inspect_social_engineering(text, category="Text / Scam")
    findings.extend(scam_findings)
    if not scam_findings:
        passed_checks += 1

    # 2. Extract and inspect URLs
    extracted_urls = sorted(set(re.findall(r"https?://[^\s<>\"')]+", text, flags=re.IGNORECASE)))
    url_findings = inspect_embedded_urls(extracted_urls, category="Links")
    findings.extend(url_findings)
    if extracted_urls and not url_findings:
        passed_checks += 1

    # 3. Suspicious shell / script execution patterns
    has_script_hit = False
    for pattern, label, sev in SCRIPT_PATTERNS:
        m = re.search(pattern, text, flags=re.IGNORECASE)
        if m:
            has_script_hit = True
            findings.append({
                "category": "Script / Command",
                "title": label,
                "severity": sev,
                "evidence": f"Matched suspicious command pattern: '{m.group(0)[:100]}'.",
                "remediation": "Never run untrusted encoded or pipe-to-shell commands copied from the web or messages."
            })

    # 4. Exposed secrets / API keys
    for pattern, label in SECRET_PATTERNS:
        if re.search(pattern, text):
            findings.append({
                "category": "Secret Exposure",
                "title": label,
                "severity": "high",
                "evidence": "Text appears to contain sensitive private key or API token material.",
                "remediation": "Do not share this text publicly; revoke and rotate the exposed credential immediately."
            })

    # 5. Dangerous file / attachment references
    found_exts = sorted({ext for ext in DANGEROUS_EXTENSIONS if re.search(rf"\b[\w.-]+{re.escape(ext)}\b", lower)})
    if found_exts:
        findings.append({
            "category": "Attachments",
            "title": "High-Risk File Extension Referenced",
            "severity": "high",
            "evidence": f"Detected risky file extension(s): {', '.join(found_exts)}.",
            "remediation": "Do not download or execute untrusted executables, APKs, scripts, or macro-enabled documents."
        })

    if not findings:
        passed_checks += 2

    if has_script_hit:
        content_kind = "Script / Command Snippet"
    elif extracted_urls:
        content_kind = "Message with Links"
    else:
        content_kind = "Plain Message / Text"

    risk = assess_risk(findings, passed_checks=passed_checks)

    return {
        "content_kind": content_kind,
        "char_count": len(text),
        "word_count": len(text.split()),
        "extracted_urls": extracted_urls[:20],
        "risk": risk,
    }
