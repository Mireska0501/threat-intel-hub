"""Analytics — risk posture aggregates. Pure functions over lists of
Vulnerability objects; no I/O, no network.
"""

from __future__ import annotations

from collections import Counter

from .models import Vulnerability


def epss_bucket(epss: float | None) -> str:
    if epss is None:
        return "unknown"
    if epss >= 0.9:
        return ">=0.9"
    if epss >= 0.5:
        return "0.5-0.9"
    if epss >= 0.1:
        return "0.1-0.5"
    return "<0.1"


def risk_posture(vulns: list[Vulnerability]) -> dict:
    """Compute risk-posture aggregates over a list of vulnerabilities."""
    total = len(vulns)
    by_severity = Counter(v.cvss_severity or "Unknown" for v in vulns)
    by_priority = Counter(v.triage_priority or "Untriaged" for v in vulns)
    kev_count = sum(1 for v in vulns if v.kev)
    epss_buckets = Counter(epss_bucket(v.epss) for v in vulns)
    top_cwes = Counter(cwe for v in vulns for cwe in v.cwe_ids).most_common(10)
    top_attack = Counter(
        t.technique_id for v in vulns for t in v.attack_techniques
    ).most_common(10)
    by_month: dict[str, int] = {}
    for v in vulns:
        if v.published and len(v.published) >= 10:
            month = v.published[:7]  # YYYY-MM bucket
            by_month[month] = by_month.get(month, 0) + 1
    return {
        "total": total,
        "by_severity": dict(sorted(by_severity.items())),
        "by_priority": dict(sorted(by_priority.items())),
        "kev_count": kev_count,
        "kev_pct": round(100 * kev_count / total, 1) if total else 0.0,
        "epss_buckets": {
            k: epss_buckets.get(k, 0)
            for k in (">=0.9", "0.5-0.9", "0.1-0.5", "<0.1", "unknown")
        },
        "top_cwes": [{"cwe": c, "count": n} for c, n in top_cwes],
        "top_attack_techniques": [{"technique": t, "count": n} for t, n in top_attack],
        "by_month": dict(sorted(by_month.items())),
        "critical_or_high": by_priority.get("Critical", 0) + by_priority.get("High", 0),
    }
