import socket
import unittest
from unittest.mock import MagicMock, patch

import requests

from analysis.content_analyzer import analyze_content
from analysis.cookie_analyzer import analyze_cookies
from analysis.email_analyzer import analyze_email
from analysis.header_analyzer import analyze_headers
from analysis.pdf_analyzer import analyze_pdf_bytes, generate_sample_pdf_bytes
from analysis.qr_analyzer import analyze_qr_payload, decode_qr_bytes, generate_sample_qr_png
from analysis.risk_engine import assess_risk
from analysis.ssrf_guard import SSRFError, build_pinned_url, validate_and_normalize_url
from analysis.tech_fingerprint import fingerprint_technologies
from analysis.text_analyzer import analyze_text
from analysis.tls_analyzer import analyze_tls
from analysis.url_analyzer import analyze_url
from app import PinnedIPAdapter, _rate_limiter, app, safe_fetch


def _fake_addrinfo(ip: str, port: int = 443):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]


class TestSSRFGuard(unittest.TestCase):
    def test_blocks_invalid_schemes_and_ports(self):
        with self.assertRaises(SSRFError):
            validate_and_normalize_url("file:///etc/passwd", {"http", "https"}, {80, 443})
        with self.assertRaises(SSRFError):
            validate_and_normalize_url("ftp://example.com", {"http", "https"}, {80, 443})
        with self.assertRaises(SSRFError):
            validate_and_normalize_url("https://example.com:8443", {"http", "https"}, {80, 443})
        with self.assertRaises(SSRFError):
            validate_and_normalize_url("https://example.com:notaport", {"http", "https"}, {80, 443})

    def test_blocks_credentials_and_internal_hostnames(self):
        for bad_url in (
            "https://user:pass@example.com",
            "http://localhost/admin",
            "http://sub.localhost/admin",
            "http://printer.local/status",
            "http://service.internal/v1",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://1.0.0.127.in-addr.arpa/",
            "http://redis/",
            "https://example.com/\r\nInjected: 1",
        ):
            with self.assertRaises(SSRFError, msg=f"Expected {bad_url} to be blocked"):
                validate_and_normalize_url(bad_url, {"http", "https"}, {80, 443})

    @patch("analysis.ssrf_guard.socket.getaddrinfo")
    def test_blocks_private_loopback_and_mapped_ips(self, mock_getaddrinfo):
        for bad_ip in (
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "2002:7f00:0001::",
            "64:ff9b::4ba:9dc0",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
        ):
            mock_getaddrinfo.return_value = _fake_addrinfo(bad_ip)
            with self.assertRaises(SSRFError, msg=f"Expected {bad_ip} to be blocked by default"):
                validate_and_normalize_url("https://rebind.example.com", {"http", "https"}, {80, 443}, allow_nat64=False)

    @patch("analysis.ssrf_guard.socket.getaddrinfo")
    def test_allows_public_ipv4_and_ipv6_and_opt_in_nat64(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = _fake_addrinfo("93.184.216.34")
        normalized, ip = validate_and_normalize_url("example.com/path", {"http", "https"}, {80, 443})
        self.assertEqual(normalized, "https://example.com/path")
        self.assertEqual(ip, "93.184.216.34")

        mock_getaddrinfo.return_value = _fake_addrinfo("2606:4700:4700::1111")
        norm6, ip6 = validate_and_normalize_url("https://example.com/v6", {"http", "https"}, {80, 443})
        self.assertEqual(norm6, "https://example.com/v6")
        self.assertEqual(ip6, "2606:4700:4700::1111")

        # NAT64 allowed only when allow_nat64=True, and still blocks embedded loopback
        mock_getaddrinfo.return_value = _fake_addrinfo("64:ff9b::4ba:9dc0")
        _, nat64_ip = validate_and_normalize_url("https://github.com", {"http", "https"}, {80, 443}, allow_nat64=True)
        self.assertEqual(nat64_ip, "64:ff9b::4ba:9dc0")

        mock_getaddrinfo.return_value = _fake_addrinfo("64:ff9b::7f00:1")
        with self.assertRaises(SSRFError):
            validate_and_normalize_url("https://rebind.example.com", {"http", "https"}, {80, 443}, allow_nat64=True)

    def test_build_pinned_url_ipv4_and_ipv6(self):
        p4, host4, hdr4 = build_pinned_url("https://example.com/login?x=1", "93.184.216.34")
        self.assertEqual(p4, "https://93.184.216.34/login?x=1")
        self.assertEqual(host4, "example.com")
        self.assertEqual(hdr4, "example.com")

        p6, host6, hdr6 = build_pinned_url("https://example.com:443/v6", "2606:4700:4700::1111")
        self.assertEqual(p6, "https://[2606:4700:4700::1111]:443/v6")
        self.assertEqual(host6, "example.com")
        self.assertEqual(hdr6, "example.com:443")


class TestAnalyzers(unittest.TestCase):
    def test_url_analyzer_flags_characteristics(self):
        report = analyze_url(
            "http://a.b.c.d.xn--example.com/login",
            "http://a.b.c.d.xn--example.com/login?" + "x" * 100,
            redirect_count=3,
        )
        titles = {f["title"] for f in report["findings"]}
        self.assertFalse(report["is_https"])
        self.assertIn("Unencrypted HTTP Protocol", titles)
        self.assertIn("Excessively Long URL", titles)
        self.assertIn("Internationalized Domain (Punycode) Detected", titles)
        self.assertIn("High Subdomain Nesting", titles)
        self.assertIn("Sensitive Keywords in URL Structure", titles)
        self.assertIn("Multiple HTTP Redirects", titles)

    def test_header_analyzer_csp_nonce_and_frame_ancestors(self):
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "script-src 'nonce-abc123' 'unsafe-inline'; frame-ancestors 'self'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=()",
        }
        report = analyze_headers(headers, is_https=True)
        self.assertEqual(report["missing_count"], 0)
        titles = {f["title"] for f in report["findings"]}
        self.assertIn("CSP Legacy Fallback ('unsafe-inline' with Nonce/Hash)", titles)
        self.assertNotIn("Missing Clickjacking Protection (X-Frame-Options)", titles)

    def test_cookie_analyzer_groups_findings(self):
        raw = [
            "session_id=abc123; Path=/",
            "prefs=dark; Path=/; Secure; HttpOnly; SameSite=Lax",
        ]
        report = analyze_cookies(raw, is_https=True)
        self.assertEqual(report["total_cookies"], 2)
        titles = {f["title"] for f in report["findings"]}
        self.assertIn("Cookie(s) Missing Secure Flag (1)", titles)
        self.assertIn("Session/Auth Cookie(s) Missing HttpOnly (1)", titles)
        self.assertIn("Cookie(s) Missing SameSite Attribute (1)", titles)

    def test_content_analyzer_mixed_content_and_http_form(self):
        html = """
        <html><body>
          <script src="http://cdn.insecure.example/lib.js"></script>
          <form action="http://example.com/login" method="post">
            <input type="password" name="pw" />
          </form>
        </body></html>
        """
        report = analyze_content(html, "https://example.com", is_https=True)
        titles = {f["title"] for f in report["findings"]}
        self.assertIn("Active Mixed Content Over HTTP", titles)
        self.assertIn("Credential/Form Submission Over Unencrypted HTTP", titles)

    def test_tech_fingerprint(self):
        html = """
        <html>
          <head>
            <title>Demo Site</title>
            <meta name="description" content="Passive test page">
            <meta name="generator" content="Hugo 0.120">
          </head>
          <body><div id="__NEXT_DATA__"></div></body>
        </html>
        """
        report = fingerprint_technologies({"Server": "cloudflare", "CF-RAY": "123"}, html)
        names = {t["name"] for t in report["technologies"]}
        self.assertIn("cloudflare", names)
        self.assertIn("Cloudflare", names)
        self.assertIn("Hugo 0.120", names)
        self.assertIn("Next.js", names)
        self.assertEqual(report["metadata"]["title"], "Demo Site")

    def test_risk_engine_grading_and_pillars(self):
        low_risk = assess_risk([{"category": "Headers", "severity": "info"}], passed_checks=6)
        self.assertEqual(low_risk["trust_score"], 100)
        self.assertEqual(low_risk["grade"], "A")
        self.assertEqual(low_risk["passed_checks"], 6)
        self.assertEqual(low_risk["pillar_scores"]["headers"], 100)

        high_risk = assess_risk([
            {"category": "TLS", "severity": "critical"},
            {"category": "Headers", "severity": "high"},
            {"category": "Headers", "severity": "high"},
            {"category": "Cookies", "severity": "medium"},
        ])
        self.assertEqual(high_risk["risk_score"], 68)
        self.assertEqual(high_risk["trust_score"], 32)
        self.assertEqual(high_risk["grade"], "F")
        self.assertEqual(high_risk["pillar_scores"]["transport"], 72)

    def test_email_analyzer_detects_phishing_signals(self):
        report = analyze_email(
            sender="PayPal Security <alert@paypa1-verify.xyz>",
            reply_to="collect@other.top",
            subject="URGENT: Your account has been suspended",
            raw_headers="Authentication-Results: mx.test; spf=fail; dkim=fail; dmarc=fail",
            body='Verify within 24 hours: <a href="http://198.51.100.10/login">https://paypal.com/login</a> invoice.docm',
        )
        titles = {f["title"] for f in report["risk"]["findings"]}
        self.assertIn("High-Risk Sender Top-Level Domain", titles)
        self.assertIn("Display-Name Brand Mismatch ('Paypal')", titles)
        self.assertIn("Reply-To Domain Mismatch", titles)
        self.assertIn("SPF Verification Failed (fail)", titles)
        self.assertIn("Deceptive Hyperlink Text Mismatch", titles)
        self.assertIn("High-Risk Attachment Extension Referenced", titles)
        self.assertLess(report["risk"]["trust_score"], 40)


class TestFlaskApp(unittest.TestCase):
    def setUp(self):
        app.testing = True
        self.client = app.test_client()
        self.client.delete("/api/history")

    def test_index_renders(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"<h1>VEIL</h1>", resp.data)
        self.assertNotIn(b"VEIL.", resp.data)
        self.assertIn(b"Look beyond the surface.", resp.data)
        self.assertIn(b"Website Trust &amp; Security Intelligence", resp.data)
        self.assertIn(b"UNDERSTAND WHAT LIES BENEATH.", resp.data)
        self.assertIn(b"QR Code Scanner", resp.data)
        self.assertIn(b"Cyber News", resp.data)
        self.assertIn(b"Incident &amp; Welfare", resp.data)

    def test_analyze_invalid_payload(self):
        resp = self.client.post("/api/analyze", json={})
        self.assertEqual(resp.status_code, 400)

    def test_analyze_blocks_localhost(self):
        resp = self.client.post("/api/analyze", json={"url": "http://127.0.0.1/test"})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("restricted", resp.get_json()["error"].lower())

    @patch("analysis.ssrf_guard.socket.getaddrinfo")
    @patch("app.requests.Session.get")
    def test_analyze_success_history_and_redirect_ssrf(self, mock_get, mock_guard_dns):
        mock_guard_dns.return_value = _fake_addrinfo("93.184.216.34")

        mock_resp = MagicMock()
        mock_resp.is_redirect = False
        mock_resp.is_permanent_redirect = False
        mock_resp.status_code = 200
        mock_resp.headers = {
            "Content-Type": "text/html; charset=utf-8",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
        }
        mock_resp.raw.headers.getlist.return_value = ["sid=1; Secure; HttpOnly; SameSite=Strict"]
        mock_resp.iter_content.return_value = [b"<html><head><title>Example</title></head><body>Hi</body></html>"]
        mock_resp.text = "<html><head><title>Example</title></head><body>Hi</body></html>"
        mock_get.return_value = mock_resp

        resp = self.client.post("/api/analyze", json={"url": "https://example.com"})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["target"]["resolved_ip"], "93.184.216.34")
        self.assertEqual(data["metadata"]["title"], "Example")
        self.assertEqual(data["cookies"]["total_cookies"], 1)
        self.assertIn("pillar_scores", data["risk"])

        # History endpoint recorded it
        hist = self.client.get("/api/history").get_json()["history"]
        self.assertEqual(len(hist), 1)
        self.assertEqual(hist[0]["scan_type"], "url")

        # Redirect to internal address is blocked on second hop
        redir_resp = MagicMock()
        redir_resp.is_redirect = True
        redir_resp.is_permanent_redirect = False
        redir_resp.headers = {"Location": "http://127.0.0.1/secret"}
        mock_get.return_value = redir_resp

        mock_guard_dns.side_effect = [
            _fake_addrinfo("93.184.216.34"),
            _fake_addrinfo("127.0.0.1"),
        ]
        blocked = self.client.post("/api/analyze", json={"url": "https://example.com"})
        self.assertEqual(blocked.status_code, 400)
        self.assertIn("restricted", blocked.get_json()["error"].lower())

    @patch("analysis.ssrf_guard.socket.getaddrinfo")
    @patch("app.requests.Session.get")
    def test_analyze_handles_timeout(self, mock_get, mock_guard_dns):
        mock_guard_dns.return_value = _fake_addrinfo("93.184.216.34")
        mock_get.side_effect = requests.exceptions.Timeout()
        resp = self.client.post("/api/analyze", json={"url": "https://example.com"})
        self.assertEqual(resp.status_code, 504)

    def test_email_endpoint_and_awareness_endpoint(self):
        email_resp = self.client.post("/api/analyze-email", json={
            "sender": "GitHub <noreply@github.com>",
            "subject": "Security alert",
            "headers": "spf=pass dkim=pass dmarc=pass",
            "body": "Review settings at https://github.com/settings/security",
        })
        self.assertEqual(email_resp.status_code, 200)
        self.assertEqual(email_resp.get_json()["risk"]["grade"], "A")

        aware_resp = self.client.get("/api/awareness")
        self.assertEqual(aware_resp.status_code, 200)
        aware = aware_resp.get_json()
        self.assertGreaterEqual(len(aware["attacks"]), 5)
        self.assertGreaterEqual(len(aware["glossary"]), 8)
        self.assertIn("full_explanation", aware["glossary"][0])
        self.assertGreaterEqual(len(aware["quiz"]), 3)

    @patch("analysis.ssrf_guard.socket.getaddrinfo")
    @patch("app.requests.Session.get")
    def test_compare_and_export_report(self, mock_get, mock_guard_dns):
        mock_guard_dns.return_value = _fake_addrinfo("93.184.216.34")
        mock_resp = MagicMock()
        mock_resp.is_redirect = False
        mock_resp.is_permanent_redirect = False
        mock_resp.status_code = 200
        mock_resp.headers = {"Content-Type": "text/html"}
        mock_resp.raw.headers.getlist.return_value = []
        mock_resp.iter_content.return_value = [b"<html><title>Test</title></html>"]
        mock_resp.text = "<html><title>Test</title></html>"
        mock_get.return_value = mock_resp

        cmp_resp = self.client.post("/api/compare", json={"url_a": "https://example.com", "url_b": "https://example.org"})
        self.assertEqual(cmp_resp.status_code, 200)
        cmp_data = cmp_resp.get_json()
        self.assertIn("url_a", cmp_data)
        self.assertIn("url_b", cmp_data)

        export_resp = self.client.post("/api/export-report", json={"scan_type": "url", "result": cmp_data["url_a"]})
        self.assertEqual(export_resp.status_code, 200)
        self.assertIn("attachment; filename=\"veil-url-summary.html\"", export_resp.headers.get("Content-Disposition", ""))
        self.assertIn(b"VEIL Passive Security Summary", export_resp.data)

    def test_qr_scanner_news_and_welfare_endpoints(self):
        # Round-trip QR generation & decoding
        png_bytes = generate_sample_qr_png("quishing")
        decoded = decode_qr_bytes(png_bytes)
        self.assertIn("bit.ly", decoded)

        qr_report = analyze_qr_payload("http://198.51.100.1/login")
        titles = {f["title"] for f in qr_report["risk"]["findings"]}
        self.assertIn("Direct IP Address in QR Code", titles)

        sample_resp = self.client.get("/api/qr-sample?kind=safe")
        self.assertEqual(sample_resp.status_code, 200)
        self.assertEqual(sample_resp.mimetype, "image/png")

        # Multipart file upload to /api/scan-qr
        import io
        wifi_png = generate_sample_qr_png("wifi")
        upload_resp = self.client.post(
            "/api/scan-qr",
            data={"file": (io.BytesIO(wifi_png), "wifi.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(upload_resp.status_code, 200)
        self.assertEqual(upload_resp.get_json()["payload_type"], "Wi-Fi Network Config")

        # News & Welfare endpoints
        news_resp = self.client.get("/api/news")
        self.assertEqual(news_resp.status_code, 200)
        self.assertGreaterEqual(len(news_resp.get_json()["essential_briefings"]), 4)

        welfare_resp = self.client.get("/api/welfare")
        self.assertEqual(welfare_resp.status_code, 200)
        wdata = welfare_resp.get_json()
        self.assertGreaterEqual(len(wdata["playbooks"]), 4)
        self.assertGreaterEqual(len(wdata["helplines"]), 4)
        self.assertGreaterEqual(len(wdata["dev_checklist"]), 6)

    def test_pdf_and_text_scanners_and_exports(self):
        import io
        # Unit check on text analyzer
        scam_report = analyze_text(
            "URGENT: Verify KYC and share OTP at http://bit.ly/kyc-update powershell.exe -enc AAAA AKIAIOSFODNN7EXAMPLE"
        )
        text_titles = {f["title"] for f in scam_report["risk"]["findings"]}
        self.assertIn("Obfuscated / Shortened URL Detected", text_titles)
        self.assertIn("Encoded / Obfuscated PowerShell Execution", text_titles)
        self.assertIn("AWS Access Key ID Exposed", text_titles)

        # POST /api/scan-text
        text_resp = self.client.post("/api/scan-text", json={
            "text": "Your account has been suspended. Verify at http://198.51.100.2/login",
            "inspect_url": False,
        })
        self.assertEqual(text_resp.status_code, 200)
        text_data = text_resp.get_json()
        self.assertLess(text_data["risk"]["trust_score"], 80)

        # Unit check on PDF analyzer with suspicious sample
        sus_pdf = generate_sample_pdf_bytes("suspicious")
        pdf_report = analyze_pdf_bytes(sus_pdf, filename="invoice.pdf")
        pdf_titles = {f["title"] for f in pdf_report["risk"]["findings"]}
        self.assertTrue(pdf_report["structural_flags"]["javascript"])
        self.assertIn("Embedded JavaScript Detected (/JS or /JavaScript)", pdf_titles)
        self.assertIn("http://bit.ly/urgent-verify-invoice-login", pdf_report["extracted_urls"])

        # Multipart upload to /api/scan-pdf
        pdf_upload = self.client.post(
            "/api/scan-pdf",
            data={"file": (io.BytesIO(sus_pdf), "invoice.pdf"), "inspect_url": "false"},
            content_type="multipart/form-data",
        )
        self.assertEqual(pdf_upload.status_code, 200)
        pdf_data = pdf_upload.get_json()
        self.assertEqual(pdf_data["filename"], "invoice.pdf")

        # Export summary reports for both PDF and Text
        pdf_export = self.client.post("/api/export-report", json={"scan_type": "pdf", "result": pdf_data})
        self.assertEqual(pdf_export.status_code, 200)
        self.assertIn("veil-pdf-summary.html", pdf_export.headers.get("Content-Disposition", ""))

        text_export = self.client.post("/api/export-report", json={"scan_type": "text", "result": text_data})
        self.assertEqual(text_export.status_code, 200)
        self.assertIn("veil-text-summary.html", text_export.headers.get("Content-Disposition", ""))

    def test_hardening_lab_backend_endpoints(self):
        dec = self.client.post(
            "/api/decode-link",
            json={"url": "https://paypal.com@xn--exmple-e1a.xyz:8443/login?next=http%3A%2F%2Fevil.top"},
        )
        self.assertEqual(dec.status_code, 200)
        dec_data = dec.get_json()
        self.assertEqual(dec_data["userinfo"], "paypal.com")
        self.assertEqual(dec_data["port"], "8443")
        self.assertGreaterEqual(len(dec_data["warnings"]), 3)

        hdr = self.client.get("/api/hardening/headers?stack=flask")
        self.assertEqual(hdr.status_code, 200)
        self.assertIn("Strict-Transport-Security", hdr.get_json()["snippet"])

        pw_weak = self.client.post("/api/hardening/password-audit", json={"password": "password"})
        self.assertEqual(pw_weak.status_code, 200)
        self.assertEqual(pw_weak.get_json()["tier"], "critical")

        pw_strong = self.client.post("/api/hardening/password-audit", json={"password": "C0ffee!Latte#Veil99"})
        self.assertEqual(pw_strong.status_code, 200)
        self.assertEqual(pw_strong.get_json()["tier"], "ok")

    @patch("analysis.wiki_service.requests.Session.get")
    def test_wikipedia_topic_and_search_endpoints(self, mock_wiki_get):
        from analysis.wiki_service import fetch_wikipedia_summary, search_wikipedia_cyber

        mock_summary_resp = MagicMock()
        mock_summary_resp.status_code = 200
        mock_summary_resp.json.return_value = {
            "title": "Phishing",
            "description": "Type of social engineering",
            "extract": "Phishing is a form of social engineering.",
            "content_urls": {"desktop": {"page": "https://en.wikipedia.org/wiki/Phishing"}},
        }
        mock_wiki_get.return_value = mock_summary_resp

        summary = fetch_wikipedia_summary("Phishing")
        self.assertIsNotNone(summary)
        self.assertEqual(summary["title"], "Phishing")

        mock_search_resp = MagicMock()
        mock_search_resp.status_code = 200
        mock_search_resp.json.return_value = {
            "query": {
                "search": [
                    {"title": "2026 Canvas data breach", "snippet": "A major <span>breach</span>", "timestamp": "2026-11-19T00:00:00Z"}
                ]
            }
        }
        mock_wiki_get.return_value = mock_search_resp
        hits = search_wikipedia_cyber("data breach")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["title"], "2026 Canvas data breach")

        aware = self.client.get("/api/awareness").get_json()
        self.assertIn("wiki_title", aware["attacks"][0])
        self.assertIn("wiki_title", aware["glossary"][0])

    @patch("analysis.ssrf_guard.socket.getaddrinfo")
    @patch("app.requests.Session.get")
    def test_safe_fetch_pins_ip_disables_proxy_and_enforces_deadline(self, mock_get, mock_guard_dns):
        mock_guard_dns.return_value = _fake_addrinfo("93.184.216.34")
        captured = {}

        def fake_get(self_session, url, **kwargs):
            captured["trust_env"] = self_session.trust_env
            captured["host_header"] = self_session.headers.get("Host")
            captured["url"] = url
            captured["adapter"] = self_session.get_adapter("https://")
            resp = MagicMock()
            resp.is_redirect = False
            resp.is_permanent_redirect = False
            resp.status_code = 200
            resp.headers = {"Content-Type": "text/plain"}
            resp.iter_content.return_value = [b"ok"]
            return resp

        with patch.dict("os.environ", {"HTTP_PROXY": "http://127.0.0.1:8888", "HTTPS_PROXY": "http://127.0.0.1:8888"}):
            with patch("app.requests.Session.get", new=fake_get):
                resp, final_url, resolved_ip, redirects = safe_fetch("https://example.com/test")

        self.assertFalse(captured["trust_env"])
        self.assertEqual(captured["url"], "https://93.184.216.34/test")
        self.assertEqual(captured["host_header"], "example.com")
        self.assertEqual(final_url, "https://example.com/test")
        self.assertEqual(resolved_ip, "93.184.216.34")
        self.assertEqual(redirects, 0)
        self.assertIsInstance(captured["adapter"], PinnedIPAdapter)

        # Verify PinnedIPAdapter sets server_hostname, assert_hostname, and keeps CERT_REQUIRED
        req = requests.Request("GET", "https://93.184.216.34/test").prepare()
        _, pool_kw = captured["adapter"].build_connection_pool_key_attributes(req, verify=True)
        self.assertEqual(pool_kw["server_hostname"], "example.com")
        self.assertEqual(pool_kw["assert_hostname"], "example.com")
        self.assertEqual(pool_kw["cert_reqs"], "CERT_REQUIRED")

        # Verify IPv6 pinned fetch rewrites to bracketed IPv6 literal while keeping Host & SNI
        mock_guard_dns.return_value = _fake_addrinfo("2606:4700:4700::1111")
        with patch("app.requests.Session.get", new=fake_get):
            _, final6, ip6, _ = safe_fetch("https://example.com/v6")
        self.assertEqual(captured["url"], "https://[2606:4700:4700::1111]/v6")
        self.assertEqual(captured["host_header"], "example.com")
        self.assertEqual(final6, "https://example.com/v6")
        self.assertEqual(ip6, "2606:4700:4700::1111")
        req6 = requests.Request("GET", "https://[2606:4700:4700::1111]/v6").prepare()
        _, pool_kw6 = captured["adapter"].build_connection_pool_key_attributes(req6, verify=True)
        self.assertEqual(pool_kw6["server_hostname"], "example.com")
        self.assertEqual(pool_kw6["assert_hostname"], "example.com")
        self.assertEqual(pool_kw6["cert_reqs"], "CERT_REQUIRED")

        # Verify compressed stream cap stops reading huge compressed payloads
        mock_guard_dns.return_value = _fake_addrinfo("93.184.216.34")
        bomb_resp = MagicMock()
        bomb_resp.is_redirect = False
        bomb_resp.is_permanent_redirect = False
        bomb_resp.raw._fp_bytes_read = 10 * 1024 * 1024
        bomb_resp.iter_content.return_value = [b"chunk1", b"chunk2", b"chunk3"]
        mock_get.return_value = bomb_resp
        capped_resp, _, _, _ = safe_fetch("https://example.com/gzip-bomb")
        self.assertEqual(capped_resp._content, b"chunk1")

        # Verify total wall-clock deadline aborts slow streaming
        slow_resp = MagicMock()
        slow_resp.is_redirect = False
        slow_resp.is_permanent_redirect = False
        slow_resp.iter_content.return_value = [b"a", b"b"]
        mock_get.return_value = slow_resp
        with patch("app.time.monotonic", side_effect=[0.0, 1.0, 1.0, 20.0]):
            with self.assertRaises(requests.exceptions.Timeout):
                safe_fetch("https://example.com/slow")

    @patch("analysis.tls_analyzer.ssl.create_default_context")
    @patch("analysis.tls_analyzer.socket.create_connection")
    def test_tls_analyzer_uses_pinned_ip_with_hostname_sni(self, mock_conn, mock_ctx):
        mock_sock = MagicMock()
        mock_conn.return_value.__enter__.return_value = mock_sock
        mock_ssock = MagicMock()
        mock_ssock.version.return_value = "TLSv1.3"
        mock_ssock.getpeercert.return_value = {}
        mock_ctx.return_value.wrap_socket.return_value.__enter__.return_value = mock_ssock

        tls_res = analyze_tls("https://example.com/page", pinned_ip="2606:4700:4700::1111")
        self.assertEqual(tls_res["protocol"], "TLSv1.3")
        mock_conn.assert_called_once_with(("2606:4700:4700::1111", 443), timeout=4.0)
        mock_ctx.return_value.wrap_socket.assert_called_once_with(mock_sock, server_hostname="example.com")

    def test_qr_oversized_pixel_bomb_rejected_and_rate_limiter_enforced(self):
        import io
        from PIL import Image

        # Create a 2200x2200 solid PNG (> 4,000,000 pixels, tiny compressed size)
        buf = io.BytesIO()
        Image.new("RGB", (2200, 2200), color=(255, 255, 255)).save(buf, format="PNG")
        bomb_bytes = buf.getvalue()

        res = self.client.post(
            "/api/scan-qr",
            data={"file": (io.BytesIO(bomb_bytes), "big.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("pixels", res.get_json()["error"].lower())

        # Rate limiting check
        _rate_limiter.reset()
        orig_test_rl = app.config.get("TEST_RATE_LIMIT", False)
        orig_limit = app.config["RATE_LIMIT_HEAVY_MAX"]
        try:
            app.config["TEST_RATE_LIMIT"] = True
            app.config["RATE_LIMIT_HEAVY_MAX"] = 2
            for _ in range(2):
                r_ok = self.client.post("/api/analyze", json={})
                self.assertEqual(r_ok.status_code, 400)
            r_limited = self.client.post("/api/analyze", json={})
            self.assertEqual(r_limited.status_code, 429)
            self.assertIn("Retry-After", r_limited.headers)
        finally:
            app.config["TEST_RATE_LIMIT"] = orig_test_rl
            app.config["RATE_LIMIT_HEAVY_MAX"] = orig_limit
            _rate_limiter.reset()


if __name__ == "__main__":
    unittest.main()
