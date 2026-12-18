INCIDENT_PLAYBOOKS = [
    {
        "id": "clicked-phish",
        "title": "I Clicked a Phishing Link or Entered My Password",
        "urgency": "Immediate Action",
        "steps": [
            "Change your password immediately from a different, trusted device (not the suspicious tab).",
            "Sign out of all active sessions ('Log out everywhere' in account security settings) to invalidate stolen session cookies.",
            "Enable or switch to app-based MFA or a FIDO2 passkey.",
            "Check email forwarding rules and connected third-party OAuth apps for unauthorized persistence.",
            "If financial details were entered, contact your bank's fraud desk immediately to freeze or replace the card."
        ]
    },
    {
        "id": "leaked-secret",
        "title": "My Repo or App Exposed an API Key / Secret",
        "urgency": "Developer Triage",
        "steps": [
            "Revoke and rotate the exposed API key, token, or database credential immediately—simply deleting the commit is not enough.",
            "Review cloud/provider audit logs for unauthorized usage during the exposure window.",
            "Move secrets to environment variables or a secret manager and add pre-commit secret scanning.",
            "Audit your repository history and invalidate any derived temporary credentials."
        ]
    },
    {
        "id": "ransomware-malware",
        "title": "I Suspect Malware or Ransomware on My Device",
        "urgency": "Contain First",
        "steps": [
            "Disconnect the device from Wi-Fi / Ethernet immediately to stop lateral spread or data exfiltration.",
            "Do NOT plug in external backup drives until the system is cleaned.",
            "Avoid paying ransoms—check NoMoreRansom.org for free official decryptors and restore from offline backups.",
            "From a clean device, rotate passwords for email, banking, and password managers."
        ]
    },
    {
        "id": "upi-qr-scam",
        "title": "I Scanned a Suspicious QR Code or Payment Scam",
        "urgency": "Verify & Report",
        "steps": [
            "Remember: receiving money NEVER requires scanning a QR code or entering your UPI/bank PIN.",
            "Close the opened webpage immediately without granting permissions or installing APK/files.",
            "Report fraudulent numbers/URLs to your national cybercrime portal and alert your bank if any transaction occurred."
        ]
    }
]

HELPLINE_DIRECTORY = [
    {"region": "India", "name": "National Cyber Crime Reporting Portal & Helpline", "contact": "cybercrime.gov.in | Dial 1930", "url": "https://cybercrime.gov.in"},
    {"region": "United States", "name": "FBI Internet Crime Complaint Center (IC3)", "contact": "ic3.gov", "url": "https://www.ic3.gov"},
    {"region": "United Kingdom", "name": "NCSC & Action Fraud", "contact": "ncsc.gov.uk | report@phishing.gov.uk", "url": "https://www.ncsc.gov.uk"},
    {"region": "Global", "name": "Have I Been Pwned (Breach Exposure Check)", "contact": "haveibeenpwned.com", "url": "https://haveibeenpwned.com"},
    {"region": "Global", "name": "No More Ransom Project", "contact": "nomoreransom.org", "url": "https://www.nomoreransom.org"},
]

DEV_SECURITY_CHECKLIST = [
    "Enforce HTTPS site-wide with HSTS (max-age=31536000; includeSubDomains)",
    "Deploy Content-Security-Policy (CSP) with nonces/hashes and frame-ancestors",
    "Set Secure, HttpOnly, and SameSite=Lax/Strict on all session cookies",
    "Validate user-supplied URLs on every redirect hop against SSRF (scheme, port, private/NAT64 IP checks)",
    "Add Subresource Integrity (SRI) hashes to static third-party CDN scripts",
    "Configure SPF, DKIM, and DMARC (p=reject) on all outbound email domains",
    "Apply rate limiting, strict input validation, and parameterized database queries",
    "Enable Dependabot / pip-audit / npm audit and secret scanning in CI/CD"
]


def get_welfare_payload() -> dict:
    return {
        "playbooks": INCIDENT_PLAYBOOKS,
        "helplines": HELPLINE_DIRECTORY,
        "dev_checklist": DEV_SECURITY_CHECKLIST,
    }
