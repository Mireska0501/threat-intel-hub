"""Deterministic, rule-based triage scoring.

This is NOT a machine-learning model. The score is a transparent weighted
sum of four public signals, so anyone can reproduce it by hand:

    triage_score = cvss_points + kev_points + epss_points + watchlist_points

    cvss_points      = CVSS base score (0-10) x 4            -> 0-40 points
    kev_points       = 30 if the CVE is in the CISA KEV catalog, else 0
    epss_points      = EPSS probability (0-1) x 20           -> 0-20 points
    watchlist_points = 10 if the CVE matches the user's watchlist, else 0

Maximum is 100. Priority bands:

    Critical  score >= 80
    High      score >= 60
    Medium    score >= 40
    Low       score <  40

Missing inputs score zero for their component (a CVE with no CVSS gets 0
CVSS points; a CVE with no EPSS gets 0 EPSS points) and the missing input
is recorded in the reasons list so the score is never silently inflated.
"""

from __future__ import annotations

from .models import TriageResult, Vulnerability

CVSS_WEIGHT = 4.0
KEV_POINTS = 30.0
EPSS_WEIGHT = 20.0
WATCHLIST_POINTS = 10.0

BANDS = (
    (80.0, "Critical"),
    (60.0, "High"),
    (40.0, "Medium"),
    (0.0, "Low"),
)


def priority_for_score(score: float) -> str:
    """Return the priority band for a score (boundary-inclusive)."""
    for threshold, name in BANDS:
        if score >= threshold:
            return name
    return "Low"  # unreachable, kept for safety


def triage(vuln: Vulnerability, watchlist_match: bool = False) -> TriageResult:
    """Score one vulnerability. Pure function — no I/O, no network."""
    reasons: list[str] = []

    cvss = vuln.cvss_score if vuln.cvss_score is not None else 0.0
    cvss_points = round(cvss * CVSS_WEIGHT, 2)
    if vuln.cvss_score is None:
        reasons.append("No CVSS score published; CVSS component is 0.")
    elif cvss >= 9.0:
        reasons.append(f"CVSS {cvss} is critical severity.")

    kev_points = KEV_POINTS if vuln.kev else 0.0
    if vuln.kev:
        reasons.append("Listed in the CISA Known Exploited Vulnerabilities catalog.")

    epss = vuln.epss if vuln.epss is not None else 0.0
    epss_points = round(epss * EPSS_WEIGHT, 2)
    if vuln.epss is None:
        reasons.append("No EPSS score available; EPSS component is 0.")
    elif epss >= 0.5:
        reasons.append(f"EPSS {epss:.3f} means a high predicted exploitation probability.")

    watchlist_points = WATCHLIST_POINTS if watchlist_match else 0.0
    if watchlist_match:
        reasons.append("Matches an entry on your watchlist.")

    score = round(cvss_points + kev_points + epss_points + watchlist_points, 2)
    score = min(score, 100.0)
    priority = priority_for_score(score)
    if not reasons:
        reasons.append("No strong exploitation signals; scored on CVSS alone.")
    return TriageResult(
        score=score,
        priority=priority,
        breakdown={
            "cvss": cvss_points,
            "kev": kev_points,
            "epss": epss_points,
            "watchlist": watchlist_points,
        },
        reasons=reasons,
    )


def apply_triage(vuln: Vulnerability, watchlist_match: bool = False) -> Vulnerability:
    """Score a vulnerability in place and return it (for convenience)."""
    result = triage(vuln, watchlist_match)
    vuln.triage_score = result.score
    vuln.triage_priority = result.priority
    return vuln
