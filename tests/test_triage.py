"""Tests for the deterministic triage formula.

Formula: score = CVSS x 4 (0-40) + KEV 30 + EPSS x 20 (0-20) + watchlist 10.
Bands: Critical >= 80, High >= 60, Medium >= 40, Low < 40.
"""

from threat_intel_hub.models import Vulnerability
from threat_intel_hub.triage import priority_for_score, triage


def _vuln(cvss=None, kev=False, epss=None):
    return Vulnerability(
        cve_id="CVE-2099-0001",
        title="test",
        description="test",
        cvss_score=cvss,
        kev=kev,
        epss=epss,
    )


def test_cvss_only_max():
    result = triage(_vuln(cvss=10.0))
    assert result.score == 40.0
    assert result.breakdown == {"cvss": 40.0, "kev": 0.0, "epss": 0.0, "watchlist": 0.0}
    assert result.priority == "Medium"


def test_full_house_is_100():
    result = triage(_vuln(cvss=10.0, kev=True, epss=1.0), watchlist_match=True)
    assert result.score == 100.0
    assert result.priority == "Critical"


def test_kev_alone():
    result = triage(_vuln(kev=True))
    assert result.score == 30.0
    assert result.priority == "Low"
    assert any("CISA" in r for r in result.reasons)


def test_epss_scaling():
    result = triage(_vuln(epss=0.5))
    assert result.breakdown["epss"] == 10.0
    result = triage(_vuln(epss=0.975))
    assert result.breakdown["epss"] == 19.5


def test_boundary_80_is_critical():
    # 40 (CVSS 10) + 30 (KEV) + 10 (EPSS 0.5) = 80 exactly
    result = triage(_vuln(cvss=10.0, kev=True, epss=0.5))
    assert result.score == 80.0
    assert result.priority == "Critical"


def test_boundary_60_is_high():
    # 30 (CVSS 7.5) + 30 (KEV) = 60 exactly
    result = triage(_vuln(cvss=7.5, kev=True))
    assert result.score == 60.0
    assert result.priority == "High"


def test_boundary_40_is_medium():
    result = triage(_vuln(cvss=10.0))
    assert result.score == 40.0
    assert result.priority == "Medium"


def test_just_below_40_is_low():
    result = triage(_vuln(cvss=9.9))
    assert result.score == 39.6
    assert result.priority == "Low"


def test_priority_for_score_boundaries():
    assert priority_for_score(100.0) == "Critical"
    assert priority_for_score(80.0) == "Critical"
    assert priority_for_score(79.9) == "High"
    assert priority_for_score(60.0) == "High"
    assert priority_for_score(59.9) == "Medium"
    assert priority_for_score(40.0) == "Medium"
    assert priority_for_score(39.9) == "Low"
    assert priority_for_score(0.0) == "Low"


def test_missing_inputs_score_zero_and_are_reported():
    result = triage(_vuln())
    assert result.score == 0.0
    assert result.priority == "Low"
    assert any("No CVSS" in r for r in result.reasons)
    assert any("No EPSS" in r for r in result.reasons)


def test_watchlist_adds_ten():
    base = triage(_vuln(cvss=5.0))
    boosted = triage(_vuln(cvss=5.0), watchlist_match=True)
    assert boosted.score == base.score + 10.0
    assert boosted.breakdown["watchlist"] == 10.0


def test_sample_log4shell_scores_critical(sample_vulns, watchlist_entries):
    from threat_intel_hub import watchlist as wl
    from threat_intel_hub.triage import apply_triage

    v = next(x for x in sample_vulns if x.cve_id == "CVE-2021-44228")
    apply_triage(v, watchlist_match=wl.is_watched(v, watchlist_entries))
    assert v.triage_score == 99.5
    assert v.triage_priority == "Critical"
