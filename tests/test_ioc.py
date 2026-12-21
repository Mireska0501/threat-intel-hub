"""Tests for IoC extraction."""

from threat_intel_hub.ioc import extract_from_vulnerability, extract_iocs


def test_extracts_public_ip_url_and_hashes():
    text = (
        "Callback to 45.155.205.233 and https://evil.example-malware.com/payload "
        "with hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 "
        "and md5 5d41402abc4b2a76b9719d911017c592."
    )
    iocs = extract_iocs(text, "description")
    by_kind = {i.kind: i.value for i in iocs}
    assert by_kind["ipv4"] == "45.155.205.233"
    assert by_kind["url"] == "https://evil.example-malware.com/payload"
    assert by_kind["sha256"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert by_kind["md5"] == "5d41402abc4b2a76b9719d911017c592"


def test_private_ips_and_example_domains_excluded():
    text = "Internal host 192.168.1.10 and 10.0.0.5 contacted example.com for docs."
    iocs = extract_iocs(text, "description")
    assert iocs == []


def test_documentation_ranges_excluded():
    text = "See 203.0.113.45 in the write-up."
    assert extract_iocs(text, "description") == []


def test_deduplication():
    text = "45.155.205.233 and again 45.155.205.233"
    iocs = extract_iocs(text, "description")
    assert len(iocs) == 1


def test_empty_text():
    assert extract_iocs("", "description") == []


def test_extract_from_vulnerability_uses_references():
    iocs = extract_from_vulnerability(
        "No indicators here.",
        ["https://vendor.example.com/advisory/CVE-2099-0001"],
    )
    assert any(i.kind == "url" for i in iocs)
    assert all(i.source.startswith("reference:") for i in iocs)


def test_sha1_extracted():
    text = "sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709 was observed."
    iocs = extract_iocs(text, "description")
    assert any(i.kind == "sha1" for i in iocs)
