"""Tests for fetcher *parsing* only — no network. HTTP is mocked nowhere
here because the parse functions take plain dicts."""

from threat_intel_hub.fetchers import (
    parse_epss_response,
    parse_kev_response,
    parse_nvd_response,
)

NVD_SAMPLE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2024-21893",
                "published": "2024-01-31T00:00:00.000",
                "descriptions": [
                    {"lang": "en", "value": "A server-side request forgery vulnerability in Ivanti Connect Secure."},
                    {"lang": "es", "value": "Una vulnerabilidad."},
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 8.2, "baseSeverity": "HIGH"}}
                    ]
                },
                "weaknesses": [
                    {"description": [{"value": "CWE-918"}]},
                    {"description": [{"value": "NVD-CWE-noinfo"}]},
                ],
                "references": [{"url": "https://forums.ivanti.com/s/article/KB21893"}],
            }
        },
        {
            "cve": {
                "id": "CVE-2099-0001",
                "published": "2099-01-01T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "No metrics yet."}],
                "metrics": {},
                "weaknesses": [],
                "references": [],
            }
        },
    ]
}

KEV_SAMPLE = {
    "vulnerabilities": [
        {
            "cveID": "CVE-2024-21893",
            "vendorProject": "Ivanti",
            "product": "Connect Secure",
            "dateAdded": "2024-02-01",
            "dueDate": "2024-02-22",
            "shortDescription": "SSRF in Ivanti Connect Secure.",
        }
    ]
}

EPSS_SAMPLE = {
    "data": [
        {"cve": "CVE-2024-21893", "epss": "0.94321", "percentile": "0.995"},
        {"cve": "CVE-2021-44228", "epss": "0.975", "percentile": "0.999"},
    ]
}


def test_parse_nvd_prefers_english_and_v31():
    vulns = parse_nvd_response(NVD_SAMPLE)
    assert len(vulns) == 2
    v = vulns[0]
    assert v["cve_id"] == "CVE-2024-21893"
    assert v["description"].startswith("A server-side request forgery")
    assert v["cvss_score"] == 8.2
    assert v["cvss_severity"] == "HIGH"
    assert v["cwe_ids"] == ["CWE-918"]
    assert v["published"] == "2024-01-31"
    assert v["references"] == ["https://forums.ivanti.com/s/article/KB21893"]


def test_parse_nvd_missing_metrics_is_none():
    vulns = parse_nvd_response(NVD_SAMPLE)
    v = vulns[1]
    assert v["cvss_score"] is None
    assert v["cvss_severity"] is None
    assert v["cwe_ids"] == []


def test_parse_kev():
    entries = parse_kev_response(KEV_SAMPLE)
    assert len(entries) == 1
    assert entries[0]["cve_id"] == "CVE-2024-21893"
    assert entries[0]["vendor"] == "Ivanti"
    assert entries[0]["product"] == "Connect Secure"
    assert entries[0]["date_added"] == "2024-02-01"


def test_parse_epss():
    entries = parse_epss_response(EPSS_SAMPLE)
    assert len(entries) == 2
    assert entries[0] == {
        "cve_id": "CVE-2024-21893",
        "epss": 0.94321,
        "percentile": 0.995,
    }


def test_parse_empty_responses():
    assert parse_nvd_response({}) == []
    assert parse_kev_response({}) == []
    assert parse_epss_response({}) == []
