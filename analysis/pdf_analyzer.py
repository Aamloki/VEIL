import io
import re

from pypdf import PdfReader, PdfWriter
from pypdf.actions import JavaScript

from analysis.risk_engine import assess_risk
from analysis.text_analyzer import inspect_embedded_urls, inspect_social_engineering


def _collect_uris_from_obj(obj, seen: set[int], uris: set[str]) -> None:
    """Recursively extracts /URI string targets from PDF annotation dictionaries."""
    if id(obj) in seen:
        return
    seen.add(id(obj))

    try:
        resolved = obj.get_object() if hasattr(obj, "get_object") else obj
    except Exception:
        return

    if isinstance(resolved, dict):
        if "/URI" in resolved:
            try:
                val = str(resolved["/URI"].get_object() if hasattr(resolved["/URI"], "get_object") else resolved["/URI"]).strip()
                if val:
                    uris.add(val)
            except Exception:
                pass
        for v in resolved.values():
            _collect_uris_from_obj(v, seen, uris)
    elif isinstance(resolved, list):
        for item in resolved:
            _collect_uris_from_obj(item, seen, uris)


def generate_sample_pdf_bytes(kind: str = "safe") -> bytes:
    """Generates a valid sample PDF in memory for instant testing."""
    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)

    if kind == "suspicious":
        writer.add_metadata({
            "/Title": "URGENT Invoice Overdue",
            "/Author": "Billing Support",
            "/Producer": "VEIL Sample Generator",
        })
        writer.add_open_action(JavaScript("app.alert('Simulated suspicious PDF JavaScript action');"))
        writer.add_uri(
            page_number=0,
            uri="http://bit.ly/urgent-verify-invoice-login",
            rect=(72, 650, 320, 680),
        )
    else:
        writer.add_metadata({
            "/Title": "Quarterly Security Hygiene Summary",
            "/Author": "VEIL Documentation",
            "/Producer": "VEIL Sample Generator",
        })
        writer.add_uri(
            page_number=0,
            uri="https://github.com",
            rect=(72, 650, 260, 680),
        )

    buf = io.BytesIO()
    writer.write(buf)
    raw = buf.getvalue()

    # For the suspicious sample, also ensure an obvious readable phishing note in metadata/info if needed
    if kind == "suspicious":
        return raw
    return raw


def analyze_pdf_bytes(pdf_bytes: bytes, filename: str = "document.pdf") -> dict:
    """
    Passively inspects a PDF document for active JavaScript, auto-open actions,
    launch commands, embedded files, extracted /URI links, and scam/phishing text cues.
    """
    if not pdf_bytes:
        raise ValueError("Uploaded PDF file is empty.")
    if not pdf_bytes[:1024].lstrip().startswith(b"%PDF-"):
        raise ValueError("Invalid file format: missing '%PDF-' header.")

    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
    except Exception as exc:
        raise ValueError(f"Could not parse PDF structure: {exc.__class__.__name__}.") from exc

    findings = []
    passed_checks = 0
    is_encrypted = bool(reader.is_encrypted)

    if is_encrypted:
        findings.append({
            "category": "PDF Structure",
            "title": "Encrypted / Password-Protected PDF",
            "severity": "info",
            "evidence": "PDF is encrypted; text and embedded objects may be hidden from static inspection.",
            "remediation": "Only open encrypted PDFs received from a verified, expected sender."
        })

    # Inspect raw PDF structural markers (catches active capabilities quickly & reliably)
    structural_flags = {
        "javascript": bool(re.search(rb"/(?:JavaScript|JS)\b", pdf_bytes)),
        "open_action": bool(re.search(rb"/(?:OpenAction|AA)\b", pdf_bytes)),
        "launch_action": bool(re.search(rb"/Launch\b", pdf_bytes)),
        "embedded_files": bool(re.search(rb"/EmbeddedFiles?\b", pdf_bytes)),
        "submit_form": bool(re.search(rb"/(?:SubmitForm|ImportData|RichMedia)\b", pdf_bytes)),
    }

    # Check PDF Catalog dictionary as well when unencrypted
    if not is_encrypted:
        try:
            root = reader.trailer.get("/Root")
            root_obj = root.get_object() if hasattr(root, "get_object") else root
            if isinstance(root_obj, dict):
                if "/OpenAction" in root_obj or "/AA" in root_obj:
                    structural_flags["open_action"] = True
                names = root_obj.get("/Names")
                names_obj = names.get_object() if hasattr(names, "get_object") else names
                if isinstance(names_obj, dict):
                    if "/JavaScript" in names_obj:
                        structural_flags["javascript"] = True
                    if "/EmbeddedFiles" in names_obj:
                        structural_flags["embedded_files"] = True
        except Exception:
            pass

    if structural_flags["launch_action"]:
        findings.append({
            "category": "PDF Active Content",
            "title": "PDF Contains /Launch Command Action",
            "severity": "critical",
            "evidence": "Detected '/Launch' action capable of invoking external programs.",
            "remediation": "Do not open this PDF in a desktop viewer; treat as high-risk malware delivery."
        })
    if structural_flags["javascript"]:
        findings.append({
            "category": "PDF Active Content",
            "title": "Embedded JavaScript Detected (/JS or /JavaScript)",
            "severity": "high",
            "evidence": "PDF contains embedded JavaScript objects.",
            "remediation": "Disable JavaScript in your PDF reader and inspect in an isolated sandbox."
        })
    else:
        passed_checks += 1

    if structural_flags["open_action"]:
        findings.append({
            "category": "PDF Active Content",
            "title": "Automatic Trigger Action (/OpenAction or /AA)",
            "severity": "high" if structural_flags["javascript"] else "medium",
            "evidence": "PDF defines an automatic action that triggers upon opening or page view.",
            "remediation": "Review why the document auto-triggers actions; disable auto-actions in viewer settings."
        })
    else:
        passed_checks += 1

    if structural_flags["embedded_files"]:
        findings.append({
            "category": "PDF Attachments",
            "title": "Embedded File Attachment Inside PDF",
            "severity": "medium",
            "evidence": "Detected '/EmbeddedFile' / '/EmbeddedFiles' container inside the PDF.",
            "remediation": "Never extract or execute files embedded inside untrusted PDFs."
        })

    if structural_flags["submit_form"]:
        findings.append({
            "category": "PDF Active Content",
            "title": "External Form Submission / RichMedia Marker",
            "severity": "medium",
            "evidence": "Detected /SubmitForm, /ImportData, or /RichMedia tag.",
            "remediation": "Verify whether external data submission is expected before interacting."
        })

    # Extract text, metadata, and /URI annotations
    metadata = {}
    if not is_encrypted and reader.metadata:
        for key in ("/Title", "/Author", "/Creator", "/Producer"):
            val = reader.metadata.get(key)
            if val:
                metadata[key.lstrip("/").lower()] = str(val)[:140]

    page_count = 0
    extracted_text_parts = []
    uri_set: set[str] = set()
    seen_ids: set[int] = set()

    if not is_encrypted:
        page_count = len(reader.pages)
        for page in reader.pages[:40]:
            try:
                txt = page.extract_text() or ""
                if txt:
                    extracted_text_parts.append(txt)
            except Exception:
                pass
            try:
                annots = page.get("/Annots")
                if annots:
                    _collect_uris_from_obj(annots, seen_ids, uri_set)
            except Exception:
                pass

    full_text = "\n".join(extracted_text_parts)
    text_for_scam_check = f"{metadata.get('title', '')}\n{full_text}"

    # Extract text URLs + /URI annotation URLs
    text_urls = re.findall(r"https?://[^\s<>\"')]+", full_text, flags=re.IGNORECASE)
    all_urls = sorted({u for u in (list(uri_set) + text_urls) if u.lower().startswith(("http://", "https://"))})

    # Check non-HTTP URIs inside /URI annotations (e.g. javascript:, file://)
    for raw_uri in uri_set:
        if raw_uri.lower().startswith(("javascript:", "file:", "data:")):
            findings.append({
                "category": "PDF Links",
                "title": "Dangerous URI Scheme in PDF Annotation",
                "severity": "critical",
                "evidence": f"Annotation targets restricted scheme: {raw_uri[:100]}",
                "remediation": "Do not click links inside this PDF."
            })

    url_findings = inspect_embedded_urls(all_urls, category="PDF Links")
    findings.extend(url_findings)
    if all_urls and not url_findings:
        passed_checks += 1

    scam_findings = inspect_social_engineering(text_for_scam_check, category="PDF Content")
    findings.extend(scam_findings)
    if not scam_findings and not is_encrypted:
        passed_checks += 1

    risk = assess_risk(findings, passed_checks=passed_checks)

    return {
        "filename": filename,
        "file_size_bytes": len(pdf_bytes),
        "page_count": page_count,
        "is_encrypted": is_encrypted,
        "metadata": metadata,
        "structural_flags": structural_flags,
        "extracted_urls": all_urls[:20],
        "text_preview": full_text.strip()[:400],
        "risk": risk,
    }
