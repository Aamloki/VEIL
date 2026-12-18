from bs4 import BeautifulSoup


def fingerprint_technologies(headers: dict, html_content: str) -> dict:
    lower_headers = {k.lower(): v for k, v in headers.items()}
    technologies = []

    if "server" in lower_headers:
        technologies.append({"name": lower_headers["server"], "source": "HTTP Server Header"})

    if "x-powered-by" in lower_headers:
        technologies.append({"name": lower_headers["x-powered-by"], "source": "X-Powered-By Header"})

    if "cf-ray" in lower_headers or "cloudflare" in lower_headers.get("server", "").lower():
        technologies.append({"name": "Cloudflare", "source": "Response Headers"})

    if "x-vercel-id" in lower_headers:
        technologies.append({"name": "Vercel", "source": "Response Headers"})

    metadata = {"title": None, "description": None, "generator": None}
    if html_content:
        soup = BeautifulSoup(html_content, "html.parser")
        if soup.title and soup.title.string:
            metadata["title"] = soup.title.string.strip()[:160]

        desc_tag = soup.find("meta", attrs={"name": "description"})
        if desc_tag and desc_tag.get("content"):
            metadata["description"] = desc_tag["content"].strip()[:300]

        gen_tag = soup.find("meta", attrs={"name": "generator"})
        if gen_tag and gen_tag.get("content"):
            gen = gen_tag["content"].strip()[:100]
            metadata["generator"] = gen
            technologies.append({"name": gen, "source": "HTML Meta Generator"})

        # Lightweight passive markers in HTML
        html_lower = html_content.lower()
        markers = [
            ("wp-content", "WordPress"),
            ("__next_data__", "Next.js"),
            ("data-reactroot", "React"),
            ("ng-version", "Angular"),
            ("bootstrap", "Bootstrap"),
        ]
        for needle, label in markers:
            if needle in html_lower and not any(t["name"] == label for t in technologies):
                technologies.append({"name": label, "source": "HTML Signature"})

    return {
        "technologies": technologies,
        "metadata": metadata,
    }
