from datetime import datetime, timezone
import html
import re
import time
import xml.etree.ElementTree as ET

import requests

from analysis.wiki_service import fetch_wikipedia_cyber_news

CACHE_TTL_SECONDS = 300
_news_cache: dict = {"fetched_at": 0.0, "items": []}

RSS_SOURCES = [
    {
        "name": "CISA Advisories",
        "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        "category": "Government Advisory",
    },
    {
        "name": "The Hacker News",
        "url": "https://feeds.feedburner.com/TheHackersNews",
        "category": "Global Threat News",
    },
    {
        "name": "BleepingComputer",
        "url": "https://www.bleepingcomputer.com/feed/",
        "category": "Security & Malware",
    },
]

CURATED_ESSENTIAL_BRIEFINGS = [
    {
        "title": "Quishing (QR Code Phishing) Targeting Corporate & Banking Users",
        "source": "VEIL Threat Brief",
        "published": "Ongoing Global Alert",
        "category": "Phishing & Scams",
        "summary": "Attackers embed malicious URLs inside QR codes in emails, parking meters, and PDF invoices to bypass traditional email link scanners and lure victims onto mobile browsers without endpoint protection.",
        "why_important": "Mobile screens hide full URLs and lack desktop hover previews, making it easy to land on lookalike login pages.",
        "action": "Always preview and inspect QR destinations with VEIL's QR Code Scanner before opening them in your browser.",
        "link": "https://www.cisa.gov/shields-up",
    },
    {
        "title": "Infostealer Malware & Session Cookie Hijacking Bypassing Passwords",
        "source": "VEIL Threat Brief",
        "published": "Critical Trend",
        "category": "Malware & Sessions",
        "summary": "Modern infostealers (Lumma, RedLine, Vidar) target browser cookie databases rather than just passwords—allowing attackers to replay active session tokens even when MFA was previously completed.",
        "why_important": "This is why short session lifetimes, HttpOnly/Secure flags, and revoking active sessions after any scare are essential.",
        "action": "Never run cracked software or unverified scripts, use passkeys where supported, and clear/revoke sessions immediately if a device is suspect.",
        "link": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    },
    {
        "title": "AI-Powered Voice Cloning & Business Email Compromise (BEC)",
        "source": "VEIL Threat Brief",
        "published": "Global Advisory",
        "category": "Social Engineering",
        "summary": "Scammers combine spoofed executive emails with short AI-cloned audio clips to pressure employees and family members into urgent wire transfers or gift card purchases.",
        "why_important": "Visual and voice cues alone are no longer reliable proof of identity during urgent financial requests.",
        "action": "Verify Reply-To headers and SPF/DKIM/DMARC with VEIL's Email Analyzer and confirm urgent payment changes via a known trusted phone number.",
        "link": "https://www.ic3.gov/",
    },
    {
        "title": "Open-Source Supply Chain Typosquatting (PyPI & npm)",
        "source": "VEIL Threat Brief",
        "published": "Developer Alert",
        "category": "Supply Chain",
        "summary": "Malicious packages with names differing by one character from popular libraries (typosquatting) steal environment variables, cloud API keys, and SSH credentials during package installation.",
        "why_important": "A single typo in 'pip install' or 'npm install' can compromise a developer workstation or CI/CD pipeline.",
        "action": "Double-check package spellings, pin dependency hashes, and enforce Subresource Integrity (SRI) on browser CDN scripts.",
        "link": "https://openssf.org/",
    },
]


def _clean_html(raw: str) -> str:
    no_tags = re.sub(r"<[^>]+>", " ", raw or "")
    unescaped = html.unescape(no_tags)
    return re.sub(r"\s+", " ", unescaped).strip()[:320]


def _parse_rss_xml(xml_text: str, source_name: str, category: str) -> list[dict]:
    items = []
    root = ET.fromstring(xml_text)

    # Standard RSS 2.0 <item>
    for item in root.findall(".//item")[:5]:
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        pub = (item.findtext("pubDate") or "Recent").strip()
        desc = _clean_html(item.findtext("description") or "")
        if title and link:
            items.append({
                "title": html.unescape(title),
                "source": source_name,
                "published": pub[:25],
                "category": category,
                "summary": desc or "Read the full advisory from the official publisher.",
                "why_important": "Live global cybersecurity advisory fetched from a trusted feed.",
                "action": "Review affected software/services and scan any referenced URLs in VEIL before visiting.",
                "link": link,
                "is_live": True,
            })

    # Atom <entry> fallback
    if not items:
        ns = {"atom": "http://www.w3.org/2005/Atom"}
        for entry in root.findall(".//atom:entry", ns)[:5]:
            title = (entry.findtext("atom:title", namespaces=ns) or "").strip()
            link_el = entry.find("atom:link", ns)
            link = (link_el.get("href") if link_el is not None else "") or ""
            pub = (entry.findtext("atom:updated", namespaces=ns) or "Recent").strip()
            desc = _clean_html(entry.findtext("atom:summary", namespaces=ns) or "")
            if title and link:
                items.append({
                    "title": html.unescape(title),
                    "source": source_name,
                    "published": pub[:25],
                    "category": category,
                    "summary": desc or "Read the full advisory from the official publisher.",
                    "why_important": "Live global cybersecurity advisory fetched from a trusted feed.",
                    "action": "Review affected software/services and scan any referenced URLs in VEIL before visiting.",
                    "link": link,
                    "is_live": True,
                })
    return items


def get_cyber_news(force_refresh: bool = False, skip_network: bool = False) -> dict:
    """
    Returns live cybersecurity news from official RSS feeds (cached for 5 mins)
    combined with essential global security briefings.
    """
    now = time.time()
    live_items: list[dict] = []

    if not skip_network:
        if not force_refresh and _news_cache["items"] and (now - _news_cache["fetched_at"] < CACHE_TTL_SECONDS):
            live_items = _news_cache["items"]
        else:
            fetched: list[dict] = []
            with requests.Session() as session:
                session.trust_env = False
                for src in RSS_SOURCES:
                    try:
                        resp = session.get(
                            src["url"],
                            timeout=(3, 5),
                            headers={"User-Agent": "VEIL-News-Reader/1.0"},
                        )
                        if resp.status_code == 200 and resp.text:
                            fetched.extend(_parse_rss_xml(resp.text, src["name"], src["category"]))
                    except Exception:
                        continue
            if fetched:
                _news_cache["items"] = fetched[:12]
                _news_cache["fetched_at"] = now
                live_items = _news_cache["items"]

    wiki_items = fetch_wikipedia_cyber_news(force_refresh=force_refresh, skip_network=skip_network)

    return {
        "live_count": len(live_items),
        "wiki_count": len(wiki_items),
        "live_news": live_items,
        "wiki_news": wiki_items,
        "essential_briefings": CURATED_ESSENTIAL_BRIEFINGS,
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    }
