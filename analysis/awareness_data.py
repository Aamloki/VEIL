ATTACK_VECTORS = [
    {
        "id": "phishing",
        "name": "Phishing & Spear Phishing",
        "wiki_title": "Phishing",
        "severity": "Critical",
        "tagline": "Deceptive messages designed to steal credentials, OTPs, or payment details.",
        "summary": "Attackers impersonate trusted brands, colleagues, or IT support via email, SMS, or lookalike websites to pressure victims into entering logins or opening malicious links.",
        "how_it_works": [
            "Reconnaissance & Spoofing: Attackers register lookalike domains (typosquatting or punycode) or spoof email display names and Reply-To headers.",
            "Psychological Lure: Messages invoke urgency ('account suspended in 24 hours', 'unauthorized sign-in') to bypass critical thinking.",
            "Credential Harvesting: Victims are routed to cloned login pages (often lacking strict security posture or hosted on newly registered domains) that capture passwords and MFA tokens."
        ],
        "red_flags": [
            "Mismatch between visible link text and actual destination domain",
            "Urgent threats demanding immediate password or payment verification",
            "Sender uses free webmail or suspicious TLDs (.xyz, .top, .click) while claiming to be corporate support"
        ],
        "defenses": [
            "Use phishing-resistant MFA (FIDO2 / WebAuthn passkeys) that binds to the exact domain.",
            "Verify sender domains, SPF/DKIM/DMARC headers, and navigate directly via bookmarks instead of email links.",
            "Inspect suspicious links with VEIL's URL & Email Analyzers before interacting."
        ]
    },
    {
        "id": "xss",
        "name": "Cross-Site Scripting (XSS)",
        "wiki_title": "Cross-site scripting",
        "severity": "High",
        "tagline": "Injecting malicious JavaScript into trusted web pages to hijack user sessions.",
        "summary": "When a web application reflects or stores untrusted input without proper encoding, attackers can execute scripts in a victim's browser.",
        "how_it_works": [
            "Payload Injection: Malicious JavaScript is placed into a URL parameter, comment field, or form input.",
            "Execution in Victim Browser: Because the browser trusts the origin, the script runs with full access to the DOM and non-HttpOnly cookies.",
            "Impact: Attackers exfiltrate session tokens, capture keystrokes, or perform unauthorized actions as the user."
        ],
        "red_flags": [
            "Missing Content-Security-Policy (CSP) or permissive 'unsafe-inline' / 'unsafe-eval' directives",
            "Session cookies lacking the HttpOnly flag",
            "Unescaped script tags or event handlers appearing in URL query strings"
        ],
        "defenses": [
            "Deploy a strict Content-Security-Policy (CSP) using cryptographic nonces or hashes.",
            "Mark all session and authentication cookies with HttpOnly so JavaScript cannot read them.",
            "Apply context-aware output encoding and sanitize rich HTML server-side."
        ]
    },
    {
        "id": "csrf",
        "name": "Cross-Site Request Forgery (CSRF)",
        "wiki_title": "Cross-site request forgery",
        "severity": "Medium",
        "tagline": "Forcing a logged-in user's browser to submit unintended state-changing requests.",
        "summary": "An attacker crafts a malicious page or hidden form that automatically submits a request to another site where the victim is already authenticated.",
        "how_it_works": [
            "Victim Holds Active Session: The user is signed into a banking or admin site with session cookies stored in their browser.",
            "Cross-Origin Trigger: Visiting an attacker-controlled page silently submits a POST request or image load to the target site.",
            "Ambient Authority: If cookies lack SameSite protections and the endpoint lacks anti-CSRF tokens, the browser sends the session cookie automatically."
        ],
        "red_flags": [
            "Session cookies missing SameSite=Lax or SameSite=Strict attributes",
            "SameSite=None cookies transmitted without Secure",
            "State-changing forms that do not validate anti-CSRF tokens or Origin headers"
        ],
        "defenses": [
            "Set SameSite=Lax or SameSite=Strict on session cookies.",
            "Validate unpredictable per-session CSRF tokens on state-changing requests.",
            "Enforce Origin / Referer header verification for sensitive API actions."
        ]
    },
    {
        "id": "ssrf",
        "name": "Server-Side Request Forgery (SSRF)",
        "wiki_title": "Server-side request forgery",
        "severity": "Critical",
        "tagline": "Tricking a backend server into fetching internal or cloud metadata resources.",
        "summary": "If an application fetches user-supplied URLs without strict network validation, attackers can probe localhost, internal APIs, or cloud instance metadata.",
        "how_it_works": [
            "Input Manipulation: An attacker supplies http://127.0.0.1 or http://169.254.169.254/latest/meta-data/ to a URL previewer or webhook.",
            "Redirect / DNS Rebinding: Attackers may return an HTTP 302 redirect from a public domain to an internal IP address.",
            "Exfiltration: The server returns internal secrets, IAM credentials, or internal service responses to the attacker."
        ],
        "red_flags": [
            "URL-fetching features that allow non-HTTP schemes (file://, gopher://) or arbitrary ports",
            "Missing DNS resolution checks against private, loopback, and link-local IP ranges",
            "Following HTTP redirects blindly without re-validating every redirect hop"
        ],
        "defenses": [
            "Allow only http/https schemes and standard web ports (80, 443).",
            "Resolve DNS and block private, loopback, link-local, and reserved IPs on every redirect hop (as VEIL's SSRF Guard does).",
            "Enforce IMDSv2 on cloud instances and isolate outbound proxy egress."
        ]
    },
    {
        "id": "mitm",
        "name": "Man-in-the-Middle & SSL Stripping",
        "wiki_title": "Man-in-the-middle attack",
        "severity": "High",
        "tagline": "Intercepting or downgrading unencrypted traffic on shared or hostile networks.",
        "summary": "On public Wi-Fi or compromised routers, attackers intercept plain HTTP traffic to read credentials, inject malware, or prevent upgrades to HTTPS.",
        "how_it_works": [
            "Traffic Interception: An attacker positions themselves between the user and the internet (ARP spoofing, rogue Wi-Fi hotspot).",
            "SSL Stripping: When a user visits an http:// address, the attacker proxies the HTTPS site to the server while keeping the user's connection unencrypted.",
            "Data Theft: Passwords, cookies without the Secure flag, and page contents are captured in cleartext."
        ],
        "red_flags": [
            "URLs starting with http:// instead of https://",
            "Missing Strict-Transport-Security (HSTS) header",
            "Cookies transmitted without the Secure attribute or active mixed content on HTTPS pages"
        ],
        "defenses": [
            "Enforce HTTPS everywhere with modern TLS 1.2 / 1.3 and valid certificates.",
            "Enable HSTS with a long max-age (31536000) and includeSubDomains.",
            "Ensure every sensitive cookie includes the Secure flag."
        ]
    },
    {
        "id": "clickjacking",
        "name": "Clickjacking (UI Redressing)",
        "wiki_title": "Clickjacking",
        "severity": "Medium",
        "tagline": "Hiding a legitimate website inside a transparent frame to hijack user clicks.",
        "summary": "Attackers overlay invisible iframes of a target web app beneath fake buttons ('Claim Prize', 'Play Video') so users unknowingly click sensitive controls.",
        "how_it_works": [
            "Framing the Target: A malicious page embeds the target application in an invisible or tiny iframe.",
            "Visual Deception: A decoy UI aligns buttons directly over the target site's 'Delete Account' or 'Authorize App' button.",
            "Unintended Action: The user clicks the decoy, actually triggering the action in the authenticated target frame."
        ],
        "red_flags": [
            "Missing X-Frame-Options header (DENY or SAMEORIGIN)",
            "Content-Security-Policy lacking a frame-ancestors directive"
        ],
        "defenses": [
            "Set Content-Security-Policy: frame-ancestors 'none' (or 'self').",
            "Include X-Frame-Options: DENY or SAMEORIGIN for legacy browser coverage."
        ]
    },
    {
        "id": "bec",
        "name": "Business Email Compromise (BEC)",
        "wiki_title": "Business email compromise",
        "severity": "Critical",
        "tagline": "Targeted impersonation of executives or vendors to divert wire transfers and data.",
        "summary": "Unlike mass phishing, BEC relies on believable impersonation, Reply-To redirection, and urgency without necessarily using malware.",
        "how_it_works": [
            "Impersonation: Attackers spoof an executive's display name or compromise a vendor's mailbox.",
            "Reply Diversion: The Reply-To address silently routes responses to an attacker-controlled domain.",
            "Fraudulent Request: Finance staff are pressured to urgently pay an updated invoice or buy gift cards."
        ],
        "red_flags": [
            "Reply-To domain differs from the From sender domain",
            "Failed SPF, DKIM, or DMARC authentication checks",
            "Unusual urgency combined with requests to change bank/payment details"
        ],
        "defenses": [
            "Enforce SPF, DKIM, and DMARC with p=reject on corporate domains.",
            "Require out-of-band phone verification for any payment or banking detail changes.",
            "Banner external emails and flag Reply-To mismatches automatically."
        ]
    }
]

CYBER_GLOSSARY = [
    {
        "term": "Phishing",
        "wiki_title": "Phishing",
        "category": "Social Engineering",
        "short": "Fraudulent messages pretending to be trusted entities to steal logins, financial data, or install malware.",
        "full_explanation": "Phishing is a social engineering attack where adversaries impersonate legitimate organizations—such as banks, cloud providers, delivery services, or internal IT teams—through email, SMS (smishing), or voice calls (vishing). Rather than breaking encryption, phishing exploits human trust, urgency, and curiosity to persuade victims to hand over credentials or execute malicious files.",
        "why_it_matters": "Over 80% of security incidents begin with social engineering or compromised credentials. One stolen login can grant attackers access to email, corporate VPNs, and financial accounts.",
        "takeaways": [
            "Always inspect the actual domain after the '@' in an email and in the browser address bar—never rely on the display name alone.",
            "Be skeptical of artificial urgency ('account suspended in 24 hours', 'immediate wire required').",
            "Use VEIL's Email Analyzer and URL Analyzer before clicking unfamiliar links."
        ],
        "example": "An email displaying 'PayPal Support' from alert@paypa1-verify.xyz asking you to log in at http://paypa1-verify.xyz/confirm."
    },
    {
        "term": "HSTS (HTTP Strict Transport Security)",
        "wiki_title": "HTTP Strict Transport Security",
        "category": "Transport Security",
        "short": "A response header telling browsers to connect ONLY over HTTPS for a domain, blocking SSL stripping attacks.",
        "full_explanation": "When a browser visits a website for the first time via HTTP, an attacker on the same Wi-Fi network can intercept that initial request before it redirects to HTTPS (an attack called SSL stripping). HSTS solves this by instructing the browser to remember—for a specified max-age in seconds—that it must automatically upgrade all future requests to HTTPS before leaving the device.",
        "why_it_matters": "Without HSTS, even sites that support HTTPS remain vulnerable to first-hop downgrade attacks on public or compromised networks.",
        "takeaways": [
            "Set max-age to at least 31536000 (1 year) and include includeSubDomains where possible.",
            "Only deploy HSTS after verifying all subdomains have valid TLS certificates.",
            "Consider HSTS preloading for critical public applications."
        ],
        "example": "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
    },
    {
        "term": "Content-Security-Policy (CSP)",
        "wiki_title": "Content Security Policy",
        "category": "Browser Defense",
        "short": "An HTTP header defining which script, style, image, and frame origins a browser is allowed to load and execute.",
        "full_explanation": "Content-Security-Policy acts like an allowlist enforced directly by the user's browser. Even if an attacker manages to inject a <script> tag into a web page (XSS), a strong CSP stops the browser from running inline scripts or loading external payloads from unauthorized domains. Modern CSPs also replace X-Frame-Options using the frame-ancestors directive.",
        "why_it_matters": "CSP provides critical defense-in-depth against Cross-Site Scripting (XSS), malicious third-party script injection, and clickjacking.",
        "takeaways": [
            "Avoid bare 'unsafe-inline' and 'unsafe-eval' in script-src; prefer cryptographic nonces ('nonce-...') or SHA-256 hashes.",
            "Use frame-ancestors 'none' or 'self' to block unauthorized framing.",
            "Start with Content-Security-Policy-Report-Only in production to catch breakage safely."
        ],
        "example": "Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-rAnd0m'; frame-ancestors 'none';"
    },
    {
        "term": "HttpOnly & Secure Cookies",
        "wiki_title": "HTTP cookie",
        "category": "Session Hygiene",
        "short": "Cookie flags that prevent JavaScript access (HttpOnly) and restrict cookies to encrypted HTTPS connections (Secure).",
        "full_explanation": "Cookies store session identifiers that keep users logged in. The Secure attribute tells the browser to send the cookie exclusively over encrypted HTTPS connections so network eavesdroppers cannot read it. The HttpOnly attribute hides the cookie from client-side JavaScript (document.cookie), ensuring an XSS vulnerability cannot silently steal the user's session token.",
        "why_it_matters": "If a session cookie lacks Secure or HttpOnly, a single network sniff or injected script can result in complete account takeover without needing the victim's password.",
        "takeaways": [
            "Always set both Secure and HttpOnly on authentication, session, and CSRF-sensitive cookies.",
            "Use the __Host- cookie prefix when possible to lock cookies to the exact host and root path over HTTPS.",
            "Pair cookie flags with short session lifetimes and rotation on login."
        ],
        "example": "Set-Cookie: __Host-session=xyz123; Path=/; Secure; HttpOnly; SameSite=Lax"
    },
    {
        "term": "SameSite Attribute",
        "wiki_title": "Cross-site request forgery",
        "category": "Session Hygiene",
        "short": "Controls whether browsers send cookies on cross-site requests (Strict, Lax, or None), defending against CSRF.",
        "full_explanation": "Historically, browsers attached a site's cookies to every request—even requests triggered by a third-party website. The SameSite attribute restricts when cookies travel across origins: 'Strict' never sends the cookie from external sites; 'Lax' allows safe top-level navigations (like clicking a link) while blocking hidden cross-site POST forms; 'None' allows cross-site sending only if Secure is also set.",
        "why_it_matters": "SameSite=Lax or Strict neutralizes most classic Cross-Site Request Forgery (CSRF) attacks automatically at the browser layer.",
        "takeaways": [
            "Default session cookies to SameSite=Lax (or Strict for high-security admin/banking panels).",
            "Never use SameSite=None without the Secure attribute—modern browsers will reject it.",
            "Combine SameSite with server-side anti-CSRF tokens for complete protection."
        ],
        "example": "Set-Cookie: auth_token=abc; Secure; HttpOnly; SameSite=Lax"
    },
    {
        "term": "SPF / DKIM / DMARC",
        "wiki_title": "DMARC",
        "category": "Email Security",
        "short": "DNS-based email authentication standards that verify authorized sending servers (SPF), cryptographic signatures (DKIM), and spoofing policy (DMARC).",
        "full_explanation": "Standard email (SMTP) originally had no built-in sender verification, allowing anyone to forge the 'From' address. SPF lists which IP addresses are allowed to send mail for a domain. DKIM attaches a cryptographic signature proving the email wasn't altered in transit. DMARC ties both together, checking domain alignment and telling receiving mail servers whether to monitor (p=none), quarantine, or reject forged messages.",
        "why_it_matters": "Without DMARC enforcement, attackers can easily spoof your brand or executive domains in phishing and Business Email Compromise campaigns.",
        "takeaways": [
            "Inspect Authentication-Results headers in suspicious emails using VEIL's Email Analyzer.",
            "Domains should publish SPF, sign outbound mail with DKIM, and enforce DMARC (p=quarantine or p=reject).",
            "Remember: valid SPF/DKIM on a lookalike domain (e.g. paypa1.xyz) still passes checks—always verify the domain itself."
        ],
        "example": "Authentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass"
    },
    {
        "term": "Punycode / IDN Homograph",
        "wiki_title": "IDN homograph attack",
        "category": "URL Deception",
        "short": "ASCII encoding (starting with xn--) for non-Latin domain characters, sometimes abused to mimic Latin brand names visually.",
        "full_explanation": "Internationalized Domain Names (IDNs) allow websites to use non-ASCII alphabets (Cyrillic, Greek, Arabic, CJK) by encoding them into ASCII strings prefixed with 'xn--'. Attackers abuse visually identical characters—such as replacing Latin 'a' or 'o' with Cyrillic 'а' or 'о'—to register lookalike domains that appear authentic to the naked eye.",
        "why_it_matters": "A homograph attack can make a malicious phishing link look identical to a trusted bank or tech company until you inspect the underlying punycode.",
        "takeaways": [
            "Watch for 'xn--' in hostnames and email sender domains—VEIL flags punycode automatically.",
            "Use a password manager or passkeys: they check the exact machine-readable domain and won't auto-fill on homographs.",
            "Copy suspicious links into VEIL's Link Anatomy Decoder to inspect the raw ASCII hostname."
        ],
        "example": "https://xn--exmple-e1a.com (renders visually close to example.com in some fonts)"
    },
    {
        "term": "Subresource Integrity (SRI)",
        "wiki_title": "Subresource Integrity",
        "category": "Supply Chain",
        "short": "A cryptographic hash in <script> or <link> tags so browsers reject third-party CDN files if tampered with.",
        "full_explanation": "Many websites load JavaScript libraries or stylesheets from external Content Delivery Networks (CDNs). If that third-party CDN is compromised, attackers can alter the script to skim passwords or payment cards (a Magecart / supply-chain attack). SRI adds a base64 cryptographic hash to the HTML tag so the browser verifies the downloaded file's exact contents before executing it.",
        "why_it_matters": "SRI protects your users even if an external CDN serving your static assets is breached.",
        "takeaways": [
            "Add integrity='sha384-...' and crossorigin='anonymous' to static third-party script and stylesheet tags.",
            "Host critical authentication or payment scripts on your own origin whenever possible.",
            "Review external script counts inside VEIL's Page Content summary."
        ],
        "example": "<script src=\"https://cdn.example.com/lib.js\" integrity=\"sha384-oqVuAfXR...\" crossorigin=\"anonymous\"></script>"
    },
    {
        "term": "Zero-Day Vulnerability",
        "wiki_title": "Zero-day vulnerability",
        "category": "Threat Intelligence",
        "short": "A newly discovered software flaw unknown to the vendor with no official patch available yet.",
        "full_explanation": "The term 'zero-day' means defenders have had zero days to prepare or patch the vulnerability since its discovery. Because no signature or update exists initially, attackers who find or buy zero-days can exploit systems before vendors ship fixes.",
        "why_it_matters": "You cannot patch what hasn't been disclosed yet—so layered security controls must limit what an exploit can reach.",
        "takeaways": [
            "Defense-in-depth headers (strict CSP, HttpOnly cookies, SSRF network isolation) reduce blast radius during zero-day events.",
            "Enable automatic security updates for browsers, OS, and dependencies.",
            "Follow least-privilege access so a single compromised component cannot access internal networks."
        ],
        "example": "Even if a frontend library has an unpatched parsing bug, a strict CSP blocks unauthorized script execution."
    },
    {
        "term": "MFA / Passkeys (FIDO2)",
        "wiki_title": "Multi-factor authentication",
        "category": "Authentication",
        "short": "Multi-factor authentication; cryptographic passkeys bind logins to the authentic domain, neutralizing phishing links.",
        "full_explanation": "Passwords alone can be phished, reused, or leaked in breaches. Multi-Factor Authentication (MFA) adds a second proof of identity (authenticator app, hardware key, or biometric passkey). FIDO2/WebAuthn passkeys go a step further: the device cryptographically signs the login challenge bound strictly to the website's true origin, making relay phishing impossible.",
        "why_it_matters": "Enabling phishing-resistant MFA is one of the highest-impact actions any user or organization can take to stop account takeovers.",
        "takeaways": [
            "Prefer FIDO2 passkeys or hardware security keys over SMS OTP codes (which are vulnerable to SIM-swapping and phishing proxies).",
            "Always pair unique, high-entropy passwords with MFA on email, banking, and cloud accounts.",
            "Test password strength locally using VEIL's Hardening Lab."
        ],
        "example": "A passkey registered on github.com will automatically refuse to sign a challenge on github-verify.xyz."
    }
]

PHISHING_QUIZ = [
    {
        "id": "quiz-1",
        "prompt": "You receive an email from 'Microsoft 365 Security <alert@micr0soft-support.top>' saying your mailbox is full and asking you to sign in at http://198.51.100.7/owa within 2 hours.",
        "answer": "phishing",
        "explanation": "Three classic red flags: typosquatted domain ('micr0soft-support.top'), high-risk TLD (.top), artificial 2-hour urgency, and a raw HTTP IP link instead of a legitimate microsoft.com HTTPS domain."
    },
    {
        "id": "quiz-2",
        "prompt": "You visit https://example.org and notice it uses TLS 1.3, valid HSTS, strict CSP with nonces, X-Content-Type-Options: nosniff, and Secure + HttpOnly + SameSite=Lax cookies.",
        "answer": "safe",
        "explanation": "Strong transport and browser defenses: encrypted TLS 1.3, HSTS prevents downgrade attacks, CSP with nonces mitigates XSS, and cookies are protected against script theft and CSRF."
    },
    {
        "id": "quiz-3",
        "prompt": "An HTML email shows a button labeled 'https://paypal.com/security', but hovering reveals the actual href is 'https://xn--pypal-1qa.com/login'.",
        "answer": "phishing",
        "explanation": "Deceptive hyperlink mismatch combined with an IDN punycode homograph ('xn--'). Never trust visible link text—always inspect the true destination."
    }
]


def get_awareness_payload() -> dict:
    return {
        "attacks": ATTACK_VECTORS,
        "glossary": CYBER_GLOSSARY,
        "quiz": PHISHING_QUIZ,
    }
