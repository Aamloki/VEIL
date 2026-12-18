SEVERITY_WEIGHTS = {
    "critical": 28,
    "high": 16,
    "medium": 8,
    "low": 3,
    "info": 0,
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

PILLAR_MAP = {
    "TLS": "transport",
    "URL": "content",
    "Content": "content",
    "Headers": "headers",
    "Cookies": "cookies",
}


def assess_risk(findings: list[dict], passed_checks: int = 0) -> dict:
    """
    Computes a transparent 0-100 risk score, matching safety grade (A-F),
    and per-pillar security posture scores using deterministic severity weights.
    """
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    pillar_penalties = {"transport": 0, "headers": 0, "cookies": 0, "content": 0}
    raw_score = 0

    for item in findings:
        sev = item.get("severity", "info").lower()
        if sev not in counts:
            sev = "info"
        counts[sev] += 1
        weight = SEVERITY_WEIGHTS[sev]
        raw_score += weight

        cat = item.get("category", "Content")
        pillar = PILLAR_MAP.get(cat, "content")
        # Treat unencrypted HTTP in URL analysis as a transport penalty too
        if cat == "URL" and "HTTP Protocol" in item.get("title", ""):
            pillar = "transport"
        pillar_penalties[pillar] += weight

    risk_score = min(100, raw_score)
    trust_score = max(0, 100 - risk_score)
    pillar_scores = {k: max(0, 100 - min(100, v)) for k, v in pillar_penalties.items()}

    if trust_score >= 90:
        grade, level = "A", "Strong Posture"
    elif trust_score >= 78:
        grade, level = "B", "Low-Moderate Risk"
    elif trust_score >= 60:
        grade, level = "C", "Moderate Risk"
    elif trust_score >= 40:
        grade, level = "D", "Elevated Risk"
    else:
        grade, level = "F", "High Risk"

    sorted_findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "info"), 4))

    return {
        "trust_score": trust_score,
        "risk_score": risk_score,
        "grade": grade,
        "risk_level": level,
        "severity_counts": counts,
        "pillar_scores": pillar_scores,
        "passed_checks": passed_checks,
        "total_findings": len(sorted_findings),
        "findings": sorted_findings,
    }
