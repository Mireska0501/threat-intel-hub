"""CLI end-to-end tests on a temp DB (no network, sample data only)."""

import json

import pytest

from threat_intel_hub.cli import main


def _run(tmp_path, *argv):
    db = tmp_path / "cli.db"
    wl = tmp_path / "watchlist.json"
    return main(["--db", str(db), "--watchlist", str(wl), *argv])


def test_load_sample_then_list(tmp_path, capsys):
    assert _run(tmp_path, "load-sample") == 0
    out = capsys.readouterr().out
    assert "Loaded 12 sample vulnerabilities" in out
    assert _run(tmp_path, "list") == 0
    out = capsys.readouterr().out
    assert "CVE-2021-44228" in out
    assert "12 vulnerabilities" in out


def test_list_json_format(tmp_path, capsys):
    _run(tmp_path, "load-sample")
    capsys.readouterr()
    assert _run(tmp_path, "list", "--format", "json") == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data) == 12
    assert data[0]["triage_score"] is not None


def test_list_filters(tmp_path, capsys):
    _run(tmp_path, "load-sample")
    capsys.readouterr()
    assert _run(tmp_path, "list", "--kev-only") == 0
    assert "11 vulnerabilities" in capsys.readouterr().out
    assert _run(tmp_path, "list", "--severity", "medium") == 0
    out = capsys.readouterr().out
    assert "CVE-2023-48795" in out
    assert "1 vulnerabilities" in out


def test_show_and_triage(tmp_path, capsys):
    _run(tmp_path, "load-sample")
    capsys.readouterr()
    assert _run(tmp_path, "show", "CVE-2023-4966") == 0
    out = capsys.readouterr().out
    assert "Citrix Bleed" in out
    assert "MITRE ATT&CK" in out
    assert _run(tmp_path, "triage", "CVE-2021-44228") == 0
    out = capsys.readouterr().out
    assert "Critical" in out
    assert "[patch]" in out
    assert "[verify]" in out


def test_show_missing_cve(tmp_path, capsys):
    _run(tmp_path, "load-sample")
    capsys.readouterr()
    assert _run(tmp_path, "show", "CVE-2099-9999") == 1


def test_watchlist_add_list_remove(tmp_path, capsys):
    assert _run(tmp_path, "watchlist", "add", "--vendor", "Apache", "--product", "Log4j") == 0
    assert _run(tmp_path, "watchlist", "list") == 0
    assert "Apache:Log4j" in capsys.readouterr().out
    assert _run(tmp_path, "watchlist", "remove", "--vendor", "Apache", "--product", "Log4j") == 0
    capsys.readouterr()
    assert _run(tmp_path, "watchlist", "list") == 0
    assert "Apache:Log4j" not in capsys.readouterr().out


def test_watchlist_add_needs_vendor_product(tmp_path, capsys):
    assert _run(tmp_path, "watchlist", "add", "--vendor", "Apache") == 1


def test_export_and_analytics(tmp_path, capsys):
    _run(tmp_path, "load-sample")
    capsys.readouterr()
    csv_out = tmp_path / "v.csv"
    json_out = tmp_path / "v.json"
    assert _run(tmp_path, "export", "--format", "csv", "--output", str(csv_out)) == 0
    assert "Exported 12 vulnerabilities" in capsys.readouterr().out
    assert _run(tmp_path, "export", "--format", "json", "--output", str(json_out)) == 0
    assert len(json.loads(json_out.read_text())) == 12
    assert _run(tmp_path, "analytics") == 0
    out = capsys.readouterr().out
    assert "Total vulnerabilities: 12" in out
    assert "KEV (known exploited): 11" in out
