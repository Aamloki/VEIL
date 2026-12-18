import io
import re
from urllib.parse import urlparse

from PIL import Image
import qrcode
import zxingcpp

from analysis.risk_engine import assess_risk

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc"
}


def decode_qr_bytes(image_bytes: bytes, max_pixels: int = 4_000_000) -> str:
    """Decodes the first QR / barcode payload from raw image bytes safely."""
    if not image_bytes:
        raise ValueError("Uploaded image is empty.")
    try:
        with Image.open(io.BytesIO(image_bytes)) as opened:
            width, height = opened.size
            if width <= 0 or height <= 0 or (width * height) > max_pixels:
                raise ValueError(
                    f"Image dimensions ({width}x{height}) exceed the maximum allowed {max_pixels:,} pixels."
                )
            img = opened.convert("RGB")
    except ValueError:
        raise
    except Image.DecompressionBombError as exc:
        raise ValueError(f"Image exceeds the maximum allowed {max_pixels:,} pixels.") from exc
    except Exception as exc:
        raise ValueError("Could not read image file. Upload a valid PNG, JPG, or WEBP image.") from exc

    results = zxingcpp.read_barcodes(img)
    if not results:
        raise ValueError("No QR code detected in the uploaded image.")
    return results[0].text.strip()


def generate_sample_qr_png(sample_kind: str) -> bytes:
    """Generates a sample QR PNG image for instant testing."""
    if sample_kind == "quishing":
        payload = "http://bit.ly/urgent-verify-account-login"
    elif sample_kind == "wifi":
        payload = "WIFI:T:WPA;S:Airport_Free_WiFi;P:password123;;"
    else:
        payload = "https://github.com"

    qr = qrcode.QRCode(border=3, box_size=8)
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def analyze_qr_payload(raw_payload: str) -> dict:
    """
    Classifies and evaluates a decoded QR code payload for quishing, payment scams,
    unencrypted URLs, shorteners, Wi-Fi auto-join risks, and deceptive schemes.
    """
    text = (raw_payload or "").strip()
    if not text:
        raise ValueError("QR payload cannot be empty.")

    lower = text.lower()
    findings = []
    passed_checks = 0
    payload_type = "Plain Text"
    extracted_url = None

    if lower.startswith(("http://", "https://")):
        payload_type = "Website URL"
        extracted_url = text
        parsed = urlparse(text)
        host = (parsed.hostname or "").lower()

        if parsed.scheme.lower() == "http":
            findings.append({
                "category": "QR / URL",
                "title": "QR Points to Unencrypted HTTP URL",
                "severity": "high",
                "evidence": f"Decoded URL uses plain HTTP: {text[:120]}",
                "remediation": "Avoid entering credentials or personal info on unencrypted HTTP destinations."
            })
        else:
            passed_checks += 1

        if host in URL_SHORTENERS:
            findings.append({
                "category": "QR / Quishing",
                "title": "Obfuscated URL Shortener Inside QR Code",
                "severity": "medium",
                "evidence": f"QR hides final destination behind shortener '{host}'.",
                "remediation": "Shortened QR links are common in quishing attacks—verify the final destination first."
            })
        if "xn--" in host:
            findings.append({
                "category": "QR / Quishing",
                "title": "Punycode Lookalike Domain in QR Code",
                "severity": "high",
                "evidence": f"Hostname contains punycode ('xn--'): {host}.",
                "remediation": "Verify domain authenticity carefully before interacting."
            })
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            findings.append({
                "category": "QR / Quishing",
                "title": "Direct IP Address in QR Code",
                "severity": "high",
                "evidence": f"QR targets raw IP '{host}' instead of a domain name.",
                "remediation": "Legitimate public services rarely distribute raw IP QR codes."
            })
        if parsed.username or parsed.password:
            findings.append({
                "category": "QR / Quishing",
                "title": "Embedded Credentials (@ Spoofing) in QR URL",
                "severity": "critical",
                "evidence": "URL contains '@' userinfo which disguises the true host.",
                "remediation": "Do not open this link; it attempts to mask the destination domain."
            })
    elif lower.startswith("wifi:"):
        payload_type = "Wi-Fi Network Config"
        findings.append({
            "category": "QR / Network",
            "title": "QR Triggers Automatic Wi-Fi Connection",
            "severity": "low",
            "evidence": f"Wi-Fi config payload: {text[:100]}",
            "remediation": "Confirm the network SSID belongs to a trusted venue; rogue Wi-Fi can intercept unencrypted traffic."
        })
    elif lower.startswith(("upi://", "bitcoin:", "ethereum:")):
        payload_type = "Payment / Crypto URI"
        findings.append({
            "category": "QR / Payment",
            "title": "Payment Initiation URI Detected",
            "severity": "medium",
            "evidence": f"Payment QR payload: {text[:120]}",
            "remediation": "Confirm recipient identity carefully. Remember: receiving money never requires scanning a QR or entering your PIN."
        })
    elif lower.startswith(("javascript:", "data:", "file:")):
        payload_type = "Dangerous Scheme"
        findings.append({
            "category": "QR / Payload",
            "title": "Potentially Dangerous URI Scheme in QR",
            "severity": "critical",
            "evidence": f"QR contains restricted scheme: {text[:80]}",
            "remediation": "Do not open or execute this QR payload."
        })
    elif lower.startswith(("tel:", "sms:", "smsto:", "mailto:")):
        payload_type = "Contact / Messaging Trigger"
        findings.append({
            "category": "QR / Social",
            "title": "QR Initiates Call, SMS, or Email",
            "severity": "info",
            "evidence": f"Payload: {text[:120]}",
            "remediation": "Verify the phone number or recipient before sending messages or sharing OTPs."
        })
    else:
        passed_checks += 1

    if not findings:
        passed_checks += 2

    risk = assess_risk(findings, passed_checks=passed_checks)
    return {
        "raw_payload": text,
        "payload_type": payload_type,
        "extracted_url": extracted_url,
        "risk": risk,
    }
