import html
import re
import time
from urllib.parse import quote

import requests

WIKI_HEADERS = {"User-Agent": "VEIL-Security-Inspector/1.0 (+https://example.local/veil)"}
WIKI_CACHE_TTL = 3600
_summary_cache: dict[str, tuple[float, dict]] = {}
_news_wiki_cache: dict = {"fetched_at": 0.0, "items": []}


def _clean_snippet(raw: str) -> str:
    no_tags = re.sub(r"<[^>]+>", "", raw or "")
    return html.unescape(re.sub(r"\s+", " ", no_tags)).strip()


def _wiki_get(url: str, params: dict | None = None) -> requests.Response:
    with requests.Session() as session:
        session.trust_env = False
        return session.get(url, params=params, headers=WIKI_HEADERS, timeout=(3, 5))


def fetch_wikipedia_summary(topic: str, skip_network: bool = False) -> dict | None:
    """
    Fetches an authoritative summary and canonical link from Wikipedia's REST API,
    with an in-memory cache.
    """
    clean_topic = (topic or "").strip()
    if not clean_topic or skip_network:
        return None

    now = time.time()
    cached = _summary_cache.get(clean_topic.lower())
    if cached and (now - cached[0] < WIKI_CACHE_TTL):
        return cached[1]

    url = f"https://en.wikipedia.org/api/rest_v1/page/summary/{quote(clean_topic.replace(' ', '_'), safe='')}"
    try:
        resp = _wiki_get(url)
        if resp.status_code != 200:
            return None
        data = resp.json()
        result = {
            "title": data.get("title") or clean_topic,
            "description": data.get("description") or "Wikipedia Reference",
            "extract": (data.get("extract") or "").strip(),
            "url": (data.get("content_urls", {}).get("desktop", {}).get("page"))
            or f"https://en.wikipedia.org/wiki/{quote(clean_topic.replace(' ', '_'))}",
        }
        if result["extract"]:
            _summary_cache[clean_topic.lower()] = (now, result)
            return result
    except Exception:
        return None
    return None


def search_wikipedia_cyber(query: str, limit: int = 6, skip_network: bool = False) -> list[dict]:
    """
    Searches Wikipedia for cybersecurity topics, vulnerabilities, or recent incidents.
    """
    q = (query or "").strip()
    if not q or skip_network:
        return []

    try:
        resp = _wiki_get(
            "https://en.wikipedia.org/w/api.php",
            params={
                "action": "query",
                "list": "search",
                "srsearch": f"{q} cybersecurity OR cyberattack OR security",
                "srlimit": limit,
                "srprop": "snippet|timestamp",
                "format": "json",
            },
        )
        if resp.status_code != 200:
            return []
        hits = resp.json().get("query", {}).get("search", [])
        results = []
        for item in hits:
            title = item.get("title", "")
            if not title:
                continue
            results.append({
                "title": title,
                "snippet": _clean_snippet(item.get("snippet", "")),
                "updated": (item.get("timestamp") or "")[:10],
                "url": f"https://en.wikipedia.org/wiki/{quote(title.replace(' ', '_'))}",
            })
        return results
    except Exception:
        return []


def fetch_wikipedia_cyber_news(force_refresh: bool = False, skip_network: bool = False) -> list[dict]:
    """
    Fetches notable recent cyber incidents and breach briefings directly from Wikipedia.
    """
    if skip_network:
        return []

    now = time.time()
    if not force_refresh and _news_wiki_cache["items"] and (now - _news_wiki_cache["fetched_at"] < 600):
        return _news_wiki_cache["items"]

    try:
        resp = _wiki_get(
            "https://en.wikipedia.org/w/api.php",
            params={
                "action": "query",
                "list": "search",
                "srsearch": "2025 2026 cyberattack ransomware breach",
                "srlimit": 6,
                "srprop": "snippet|timestamp",
                "format": "json",
            },
        )
        if resp.status_code != 200:
            return []
        hits = resp.json().get("query", {}).get("search", [])
        items = []
        for hit in hits:
            title = hit.get("title", "")
            if not title:
                continue
            summary_obj = fetch_wikipedia_summary(title)
            extract = summary_obj["extract"] if summary_obj else _clean_snippet(hit.get("snippet", ""))
            page_url = summary_obj["url"] if summary_obj else f"https://en.wikipedia.org/wiki/{quote(title.replace(' ', '_'))}"
            items.append({
                "title": title,
                "source": "Wikipedia",
                "published": f"Updated {(hit.get('timestamp') or 'Recently')[:10]}",
                "category": "Wikipedia Incident Brief",
                "summary": extract[:320] + ("..." if len(extract) > 320 else ""),
                "why_important": "Peer-reviewed, continuously updated encyclopedia record of major cyber incidents and threat campaigns.",
                "action": "Click 'Read Brief' to view the full Wikipedia overview or open the Wikipedia article directly.",
                "link": page_url,
                "is_live": True,
            })
        if items:
            _news_wiki_cache["items"] = items
            _news_wiki_cache["fetched_at"] = now
        return items
    except Exception:
        return []
