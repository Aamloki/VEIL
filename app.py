from collections import deque
from datetime import datetime, timezone
from functools import wraps
from threading import Lock
import time
import uuid

import requests
from requests.adapters import HTTPAdapter
from flask import Flask, Response, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

from config import Config
from analysis.ssrf_guard import SSRFError, build_pinned_url, validate_and_normalize_url
from analysis.url_analyzer import analyze_url
from analysis.tls_analyzer import analyze_tls
from analysis.header_analyzer import analyze_headers
from analysis.cookie_analyzer import analyze_cookies
from analysis.content_analyzer import analyze_content
from analysis.tech_fingerprint import fingerprint_technologies
from analysis.risk_engine import assess_risk
from analysis.email_analyzer import analyze_email
from analysis.awareness_data import get_awareness_payload
from analysis.news_service import get_cyber_news
from analysis.wiki_service import fetch_wikipedia_summary, search_wikipedia_cyber
from analysis.welfare_data import get_welfare_payload
from analysis.qr_analyzer import analyze_qr_payload, decode_qr_bytes, generate_sample_qr_png
from analysis.text_analyzer import analyze_text
from analysis.pdf_analyzer import analyze_pdf_bytes, generate_sample_pdf_bytes
from analysis.hardening_service import audit_password_strength, decode_link_anatomy, get_header_snippet

app = Flask(__name__)
app.config.from_object(Config)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

MAX_HISTORY_ITEMS = 10
MAX_QR_IMAGE_BYTES = 5 * 1024 * 1024
MAX_PDF_BYTES = 10 * 1024 * 1024
_history_lock = Lock()
_scan_history: deque[dict] = deque(maxlen=MAX_HISTORY_ITEMS)


class SlidingWindowRateLimiter:
    """Thread-safe per-process sliding-window rate limiter keyed by bucket and client IP."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._hits: dict[tuple[str, str], deque[float]] = {}

    def check(self, bucket: str, client_ip: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, client_ip)
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(q[0] + window_seconds - now) + 1)
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


_rate_limiter = SlidingWindowRateLimiter()


def rate_limit(tier: str = "heavy"):
    """Enforces per-IP sliding-window rate limits on public scanning endpoints."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            enabled = app.config.get("RATE_LIMIT_ENABLED", True)
            if enabled and (not app.testing or app.config.get("TEST_RATE_LIMIT", False)):
                limit = (
                    app.config.get("RATE_LIMIT_HEAVY_MAX", 20)
                    if tier == "heavy"
                    else app.config.get("RATE_LIMIT_LIGHT_MAX", 40)
                )
                window = app.config.get("RATE_LIMIT_WINDOW_SECONDS", 60)
                client_ip = request.remote_addr or "127.0.0.1"
                allowed, retry_after = _rate_limiter.check(tier, client_ip, limit, window)
                if not allowed:
                    resp = jsonify({"error": f"Rate limit exceeded. Try again in {retry_after}s."})
                    resp.status_code = 429
                    resp.headers["Retry-After"] = str(retry_after)
                    return resp
            return fn(*args, **kwargs)
        return wrapper
    return decorator


class PinnedIPAdapter(HTTPAdapter):
    """
    HTTPAdapter that pins TLS SNI and certificate hostname validation to the
    original validated domain while the TCP socket connects to the pinned IP.
    """

    def __init__(self, server_hostname: str, **kwargs):
        self.server_hostname = server_hostname
        super().__init__(**kwargs)

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        host_params, pool_kwargs = super().build_connection_pool_key_attributes(request, verify, cert)
        if host_params.get("scheme") == "https":
            pool_kwargs["server_hostname"] = self.server_hostname
            pool_kwargs["assert_hostname"] = self.server_hostname
        return host_params, pool_kwargs


def _record_history(scan_type: str, label: str, result: dict) -> dict:
    risk = result["risk"]
    entry = {
        "id": str(uuid.uuid4())[:8],
        "scan_type": scan_type,
        "label": label,
        "trust_score": risk["trust_score"],
        "grade": risk["grade"],
        "risk_level": risk["risk_level"],
        "total_findings": risk["total_findings"],
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "result": result,
    }
    with _history_lock:
        _scan_history.appendleft(entry)
    return entry


def safe_fetch(url: str) -> tuple[requests.Response, str, str, int]:
    """
    Performs a controlled HTTP GET with per-hop SSRF validation, IP pinning,
    disabled environment proxies, strict timeouts + wall-clock deadline, and size caps.
    """
    current_url = url
    redirects = 0
    deadline = time.monotonic() + app.config.get("MAX_FETCH_SECONDS", 15)
    connect_timeout, read_timeout = app.config["REQUEST_TIMEOUT"]
    max_decompressed = app.config["MAX_RESPONSE_BYTES"]
    max_compressed = app.config.get("MAX_COMPRESSED_BYTES", max_decompressed * 2)

    for _ in range(app.config["MAX_REDIRECTS"] + 1):
        if time.monotonic() > deadline:
            raise requests.exceptions.Timeout("Target website exceeded total fetch deadline.")

        normalized_url, resolved_ip = validate_and_normalize_url(
            current_url,
            app.config["ALLOWED_SCHEMES"],
            app.config["ALLOWED_PORTS"],
            allow_nat64=app.config.get("ALLOW_NAT64", False),
        )
        pinned_url, ascii_hostname, host_header = build_pinned_url(normalized_url, resolved_ip)

        remaining = max(0.5, deadline - time.monotonic())
        hop_timeout = (min(connect_timeout, remaining), min(read_timeout, remaining))

        with requests.Session() as session:
            session.trust_env = False
            session.mount("https://", PinnedIPAdapter(ascii_hostname))
            session.headers.update({
                "User-Agent": app.config["USER_AGENT"],
                "Host": host_header,
            })

            resp = session.get(
                pinned_url,
                timeout=hop_timeout,
                allow_redirects=False,
                stream=True,
            )

            if resp.is_redirect or resp.is_permanent_redirect:
                location = resp.headers.get("Location")
                resp.close()
                if not location:
                    raise SSRFError("Redirect response lacked a Location header.")
                current_url = requests.compat.urljoin(normalized_url, location)
                redirects += 1
                continue

            chunks = []
            total = 0
            try:
                for chunk in resp.iter_content(chunk_size=8192):
                    if time.monotonic() > deadline:
                        raise requests.exceptions.Timeout("Target website exceeded total fetch deadline.")
                    if chunk:
                        total += len(chunk)
                        if total > max_decompressed:
                            break
                        chunks.append(chunk)
                    raw_read = getattr(getattr(resp, "raw", None), "_fp_bytes_read", 0)
                    if isinstance(raw_read, int) and raw_read > max_compressed:
                        break
                resp._content = b"".join(chunks)
            finally:
                resp.close()

            return resp, normalized_url, resolved_ip, redirects

    raise SSRFError(f"Exceeded maximum redirect limit ({app.config['MAX_REDIRECTS']}).")


def _run_url_pipeline(raw_url: str) -> dict:
    """Validates, fetches via pinned IP, and runs all passive URL/TLS/HTTP/content analyzers."""
    response, final_url, resolved_ip, redirect_count = safe_fetch(raw_url)

    raw_cookies = []
    if hasattr(response.raw, "headers") and hasattr(response.raw.headers, "getlist"):
        raw_cookies = response.raw.headers.getlist("Set-Cookie")
    elif "Set-Cookie" in response.headers:
        raw_cookies = [response.headers["Set-Cookie"]]

    content_type = response.headers.get("Content-Type", "")
    html_body = response.text if "text/html" in content_type.lower() else ""

    url_report = analyze_url(final_url, final_url, redirect_count)
    tls_report = analyze_tls(final_url, pinned_ip=resolved_ip) if not app.testing else {
        "enabled": url_report["is_https"],
        "protocol": "TLSv1.3" if url_report["is_https"] else None,
        "issuer": None,
        "subject": None,
        "expires_in_days": None,
        "findings": [],
    }
    header_report = analyze_headers(dict(response.headers), url_report["is_https"])
    cookie_report = analyze_cookies(raw_cookies, url_report["is_https"])
    content_report = analyze_content(html_body, final_url, url_report["is_https"])
    tech_report = fingerprint_technologies(dict(response.headers), html_body)

    passed_checks = (
        (1 if url_report["is_https"] else 0)
        + (1 if tls_report.get("protocol") in {"TLSv1.2", "TLSv1.3"} else 0)
        + header_report["present_count"]
        + (1 if content_report["mixed_content_count"] == 0 and html_body else 0)
    )

    all_findings = (
        url_report["findings"]
        + tls_report["findings"]
        + header_report["findings"]
        + cookie_report["findings"]
        + content_report["findings"]
    )
    risk_report = assess_risk(all_findings, passed_checks=passed_checks)

    return {
        "target": {
            "submitted_url": final_url,
            "final_url": final_url,
            "resolved_ip": resolved_ip,
            "status_code": response.status_code,
            "content_type": content_type,
        },
        "risk": risk_report,
        "url_analysis": {k: v for k, v in url_report.items() if k != "findings"},
        "tls": {k: v for k, v in tls_report.items() if k != "findings"},
        "headers": {k: v for k, v in header_report.items() if k != "findings"},
        "cookies": {k: v for k, v in cookie_report.items() if k != "findings"},
        "content": {k: v for k, v in content_report.items() if k != "findings"},
        "technologies": tech_report["technologies"],
        "metadata": tech_report["metadata"],
    }


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
@rate_limit("heavy")
def api_analyze():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or "url" not in payload:
        return jsonify({"error": "Invalid JSON body. Expected {\"url\": \"https://...\"}."}), 400

    try:
        result = _run_url_pipeline(payload.get("url", ""))
    except SSRFError as exc:
        return jsonify({"error": str(exc)}), 400
    except requests.exceptions.Timeout:
        return jsonify({"error": "The target website timed out."}), 504
    except requests.exceptions.SSLError:
        return jsonify({"error": "TLS/SSL certificate verification failed for the target website."}), 502
    except requests.exceptions.RequestException as exc:
        return jsonify({"error": f"Unable to reach target website: {exc.__class__.__name__}."}), 502

    history_entry = _record_history("url", result["target"]["final_url"], result)
    result["history_id"] = history_entry["id"]
    return jsonify(result)


@app.route("/api/compare", methods=["POST"])
@rate_limit("heavy")
def api_compare():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload.get("url_a") or not payload.get("url_b"):
        return jsonify({"error": "Please provide both 'url_a' and 'url_b' to compare."}), 400

    results = {}
    for key in ("url_a", "url_b"):
        try:
            results[key] = _run_url_pipeline(payload[key])
        except SSRFError as exc:
            return jsonify({"error": f"{key.upper()}: {exc}"}), 400
        except requests.exceptions.Timeout:
            return jsonify({"error": f"{key.upper()}: Target website timed out."}), 504
        except requests.exceptions.SSLError:
            return jsonify({"error": f"{key.upper()}: TLS/SSL verification failed."}), 502
        except requests.exceptions.RequestException as exc:
            return jsonify({"error": f"{key.upper()}: Unable to reach target ({exc.__class__.__name__})."}), 502

    return jsonify(results)


@app.route("/api/analyze-email", methods=["POST"])
@rate_limit("light")
def api_analyze_email():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON body for email analysis."}), 400

    sender = str(payload.get("sender", "")).strip()
    reply_to = str(payload.get("reply_to", "")).strip()
    subject = str(payload.get("subject", "")).strip()
    raw_headers = str(payload.get("headers", "")).strip()
    body = str(payload.get("body", "")).strip()

    if not any([sender, subject, raw_headers, body]):
        return jsonify({"error": "Please provide at least an email subject, sender, headers, or message body."}), 400

    if len(body) > 200_000 or len(raw_headers) > 100_000:
        return jsonify({"error": "Email content exceeds maximum allowed size."}), 400

    result = analyze_email(sender, reply_to, subject, raw_headers, body)
    label = subject or "(No subject)"
    if sender:
        label = f"{sender} — {label}"
    history_entry = _record_history("email", label[:90], result)
    result["history_id"] = history_entry["id"]
    return jsonify(result)


@app.route("/api/qr-sample", methods=["GET"])
def api_qr_sample():
    kind = request.args.get("kind", "safe")
    png_bytes = generate_sample_qr_png(kind)
    return Response(png_bytes, mimetype="image/png")


@app.route("/api/scan-qr", methods=["POST"])
@rate_limit("heavy")
def api_scan_qr():
    raw_payload = None
    inspect_url = True
    max_pixels = app.config.get("MAX_QR_IMAGE_PIXELS", 4_000_000)

    if "file" in request.files:
        uploaded = request.files["file"]
        img_bytes = uploaded.read(MAX_QR_IMAGE_BYTES + 1)
        if len(img_bytes) > MAX_QR_IMAGE_BYTES:
            return jsonify({"error": "QR image exceeds 5 MB size limit."}), 400
        try:
            raw_payload = decode_qr_bytes(img_bytes, max_pixels=max_pixels)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        inspect_url = request.form.get("inspect_url", "true").lower() != "false"
    else:
        body = request.get_json(silent=True) or {}
        if body.get("sample"):
            sample_png = generate_sample_qr_png(body["sample"])
            raw_payload = decode_qr_bytes(sample_png, max_pixels=max_pixels)
        elif body.get("payload"):
            raw_payload = str(body["payload"]).strip()
        inspect_url = bool(body.get("inspect_url", True))

    if not raw_payload:
        return jsonify({"error": "Upload a QR code image or provide a QR payload."}), 400

    try:
        qr_report = analyze_qr_payload(raw_payload)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    url_scan = None
    url_scan_error = None
    if inspect_url and qr_report.get("extracted_url"):
        try:
            url_scan = _run_url_pipeline(qr_report["extracted_url"])
        except (SSRFError, requests.exceptions.RequestException) as exc:
            url_scan_error = str(exc)

    qr_report["url_scan"] = url_scan
    qr_report["url_scan_error"] = url_scan_error

    history_entry = _record_history("qr", raw_payload[:90], qr_report)
    qr_report["history_id"] = history_entry["id"]
    return jsonify(qr_report)


@app.route("/api/scan-text", methods=["POST"])
@rate_limit("light")
def api_scan_text():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not str(payload.get("text", "")).strip():
        return jsonify({"error": "Please provide text or a message to scan."}), 400

    raw_text = str(payload.get("text", ""))
    if len(raw_text) > 200_000:
        return jsonify({"error": "Text input exceeds 200,000 character limit."}), 400

    inspect_url = bool(payload.get("inspect_url", True))
    try:
        report = analyze_text(raw_text)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    url_scan = None
    url_scan_error = None
    if inspect_url and report.get("extracted_urls"):
        try:
            url_scan = _run_url_pipeline(report["extracted_urls"][0])
        except (SSRFError, requests.exceptions.RequestException) as exc:
            url_scan_error = str(exc)

    report["url_scan"] = url_scan
    report["url_scan_error"] = url_scan_error

    preview_label = " ".join(raw_text.strip().split())[:75]
    history_entry = _record_history("text", preview_label, report)
    report["history_id"] = history_entry["id"]
    return jsonify(report)


@app.route("/api/pdf-sample", methods=["GET"])
def api_pdf_sample():
    kind = request.args.get("kind", "safe")
    pdf_bytes = generate_sample_pdf_bytes(kind)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'inline; filename="veil-sample-{kind}.pdf"'},
    )


@app.route("/api/scan-pdf", methods=["POST"])
@rate_limit("heavy")
def api_scan_pdf():
    pdf_bytes = None
    filename = "document.pdf"
    inspect_url = True

    if "file" in request.files:
        uploaded = request.files["file"]
        filename = (uploaded.filename or "document.pdf")[:120]
        pdf_bytes = uploaded.read(MAX_PDF_BYTES + 1)
        if len(pdf_bytes) > MAX_PDF_BYTES:
            return jsonify({"error": "PDF file exceeds 10 MB size limit."}), 400
        inspect_url = request.form.get("inspect_url", "true").lower() != "false"
    else:
        body = request.get_json(silent=True) or {}
        if body.get("sample"):
            sample_kind = str(body["sample"])
            filename = f"veil-sample-{sample_kind}.pdf"
            pdf_bytes = generate_sample_pdf_bytes(sample_kind)
            inspect_url = bool(body.get("inspect_url", True))

    if pdf_bytes is None:
        return jsonify({"error": "Upload a PDF file or select a sample PDF."}), 400

    try:
        report = analyze_pdf_bytes(pdf_bytes, filename=filename)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    url_scan = None
    url_scan_error = None
    if inspect_url and report.get("extracted_urls"):
        try:
            url_scan = _run_url_pipeline(report["extracted_urls"][0])
        except (SSRFError, requests.exceptions.RequestException) as exc:
            url_scan_error = str(exc)

    report["url_scan"] = url_scan
    report["url_scan_error"] = url_scan_error

    history_entry = _record_history("pdf", filename[:90], report)
    report["history_id"] = history_entry["id"]
    return jsonify(report)


@app.route("/api/export-report", methods=["POST"])
@rate_limit("light")
def api_export_report():
    """Generates a standalone downloadable HTML summary report from a scan result."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or "result" not in payload:
        return jsonify({"error": "Missing scan result payload for export."}), 400

    scan_type = payload.get("scan_type", "url")
    data = payload["result"]
    if not isinstance(data, dict) or "risk" not in data:
        return jsonify({"error": "Invalid scan result format."}), 400

    if scan_type == "email":
        title = f"Email: {data.get('subject', '(No subject)')}"
        auth = data.get("auth_checks", {})
        summary_items = [
            ("Sender", data.get("sender", "Not provided")),
            ("Sender Domain", data.get("sender_domain", "Unknown")),
            ("Reply-To Domain", data.get("reply_to_domain") or "Same / Not set"),
            ("SPF / DKIM / DMARC", f"{auth.get('spf', 'N/A')} / {auth.get('dkim', 'N/A')} / {auth.get('dmarc', 'N/A')}"),
            ("Extracted URLs", str(len(data.get("extracted_urls", [])))),
        ]
    elif scan_type == "qr":
        title = f"QR Payload ({data.get('payload_type', 'QR')})"
        url_scan = data.get("url_scan") or {}
        summary_items = [
            ("Payload Type", data.get("payload_type", "Unknown")),
            ("Decoded Content", data.get("raw_payload", "N/A")),
            ("Linked URL Trust", f"{url_scan['risk']['trust_score']}/100 ({url_scan['risk']['grade']})" if url_scan else "Not inspected / N/A"),
        ]
    elif scan_type == "pdf":
        title = f"PDF: {data.get('filename', 'document.pdf')}"
        flags = data.get("structural_flags", {})
        active = [k for k, v in flags.items() if v]
        summary_items = [
            ("Filename", data.get("filename", "document.pdf")),
            ("Pages", str(data.get("page_count", 0))),
            ("Encrypted", "Yes" if data.get("is_encrypted") else "No"),
            ("Active Flags", ", ".join(active) if active else "None"),
            ("Extracted URLs", str(len(data.get("extracted_urls", [])))),
        ]
    elif scan_type == "text":
        title = f"Text Scan ({data.get('content_kind', 'Text')})"
        summary_items = [
            ("Content Type", data.get("content_kind", "Text")),
            ("Length", f"{data.get('char_count', 0)} chars / {data.get('word_count', 0)} words"),
            ("Extracted URLs", str(len(data.get("extracted_urls", [])))),
        ]
    else:
        target = data.get("target", {})
        tls = data.get("tls", {})
        headers = data.get("headers", {})
        cookies = data.get("cookies", {})
        title = target.get("final_url", "Website Security Scan")
        summary_items = [
            ("Final URL", target.get("final_url", "N/A")),
            ("Resolved IP", target.get("resolved_ip", "N/A")),
            ("HTTP Status", str(target.get("status_code", "N/A"))),
            ("TLS Protocol", tls.get("protocol") or ("None (HTTP)" if not tls.get("enabled") else "Enabled")),
            ("Security Headers", f"{headers.get('present_count', 0)} present / {headers.get('missing_count', 0)} missing"),
            ("Cookies Observed", str(cookies.get("total_cookies", 0))),
        ]

    html_doc = render_template(
        "report.html",
        title=title,
        scan_type=scan_type,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        risk=data["risk"],
        summary_items=summary_items,
    )

    filename = f"veil-{scan_type}-summary.html"
    return Response(
        html_doc,
        mimetype="text/html; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.route("/api/history", methods=["GET"])
def api_get_history():
    with _history_lock:
        items = list(_scan_history)
    return jsonify({"history": items, "max_items": MAX_HISTORY_ITEMS})


@app.route("/api/history", methods=["DELETE"])
def api_clear_history():
    with _history_lock:
        _scan_history.clear()
    return jsonify({"cleared": True, "history": []})


@app.route("/api/awareness", methods=["GET"])
def api_awareness():
    return jsonify(get_awareness_payload())


@app.route("/api/news", methods=["GET"])
def api_news():
    refresh = request.args.get("refresh") == "1"
    return jsonify(get_cyber_news(force_refresh=refresh, skip_network=app.testing))


@app.route("/api/wiki-topic", methods=["GET"])
@rate_limit("light")
def api_wiki_topic():
    topic = request.args.get("topic", "").strip()
    if not topic:
        return jsonify({"error": "Missing 'topic' query parameter."}), 400
    summary = fetch_wikipedia_summary(topic, skip_network=app.testing)
    if not summary:
        return jsonify({"found": False, "topic": topic}), 200
    return jsonify({"found": True, **summary})


@app.route("/api/wiki-search", methods=["GET"])
@rate_limit("light")
def api_wiki_search():
    query = request.args.get("q", "").strip()
    if not query:
        return jsonify({"results": []})
    results = search_wikipedia_cyber(query, skip_network=app.testing)
    return jsonify({"query": query, "results": results})


@app.route("/api/welfare", methods=["GET"])
def api_welfare():
    return jsonify(get_welfare_payload())


@app.route("/api/decode-link", methods=["POST"])
@rate_limit("light")
def api_decode_link():
    payload = request.get_json(silent=True) or {}
    try:
        return jsonify(decode_link_anatomy(str(payload.get("url", ""))))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/hardening/headers", methods=["GET"])
def api_hardening_headers():
    stack = request.args.get("stack", "nginx")
    return jsonify(get_header_snippet(stack))


@app.route("/api/hardening/password-audit", methods=["POST"])
@rate_limit("light")
def api_password_audit():
    payload = request.get_json(silent=True) or {}
    try:
        return jsonify(audit_password_strength(str(payload.get("password", ""))))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=Config.DEBUG)
