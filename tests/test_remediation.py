"""Tests for remediation plans (templates + DeepSeek generator)."""

import pytest

from threat_intel_hub.models import Vulnerability
from threat_intel_hub.remediation import (
    DeepSeekError,
    family_for_cwe,
    generate_plan,
    parse_generated_plan,
    plan_for,
    template_plan,
)


def _vuln(cwe_ids=None):
    return Vulnerability(
        cve_id="CVE-2099-0001",
        title="test",
        description="A SQL injection flaw lets attackers run queries.",
        cvss_score=9.8,
        cwe_ids=cwe_ids or ["CWE-89"],
        references=["https://example.com/advisory"],
    )


def test_sql_injection_template_has_four_phases():
    steps = template_plan(_vuln())
    assert [s.phase for s in steps] == ["patch", "workaround", "detect", "verify"]
    assert "parameterised" in steps[0].text
    assert "never invent" not in steps[0].text.lower()


def test_unknown_cwe_uses_default_template():
    steps = template_plan(_vuln(["CWE-9999"]))
    assert family_for_cwe(["CWE-9999"]) == "DEFAULT"
    assert len(steps) == 4


def test_first_matching_cwe_wins():
    assert family_for_cwe(["CWE-9999", "CWE-79"]) == "CWE-79"
    assert family_for_cwe([]) == "DEFAULT"


def test_template_never_invents_a_version():
    for cwe in ["CWE-79", "CWE-89", "CWE-20", "CWE-22", "CWE-78", "CWE-94",
                "CWE-119", "CWE-269", "CWE-287", "CWE-400", "CWE-502",
                "CWE-918", "CWE-434", "CWE-798", "CWE-862", "CWE-306"]:
        steps = template_plan(_vuln([cwe]))
        assert len(steps) == 4
        for step in steps:
            assert "version 1." not in step.text
            assert "upgrade to version" not in step.text.lower()


def test_plan_for_without_generate_uses_template():
    steps, source = plan_for(_vuln(), generate=False)
    assert source == "template"
    assert len(steps) == 4


def test_generate_without_key_raises(monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with pytest.raises(DeepSeekError, match="No DeepSeek API key"):
        generate_plan(_vuln())


def test_plan_for_generate_falls_back_to_template_without_key(monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    steps, source = plan_for(_vuln(), generate=True)
    assert source == "template"
    assert len(steps) == 4


def test_parse_generated_plan_sections():
    text = (
        "Patch: Upgrade to 2.4.1 as stated in the advisory.\n"
        "Workaround: Block the endpoint at the WAF.\n"
        "Detect: Search logs for UNION SELECT.\n"
        "Verify: Re-run the probe."
    )
    steps = parse_generated_plan(text)
    assert [s.phase for s in steps] == ["patch", "workaround", "detect", "verify"]
    assert "2.4.1" in steps[0].text


def test_parse_generated_plan_fallback():
    steps = parse_generated_plan("Just do the patch.")
    assert len(steps) == 1
    assert steps[0].phase == "patch"
