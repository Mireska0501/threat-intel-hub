"""Tests for the JSON watchlist."""

from threat_intel_hub import watchlist as wl
from threat_intel_hub.models import Vulnerability, WatchlistEntry


def _vuln(description):
    return Vulnerability(
        cve_id="CVE-2099-0001", title="test", description=description
    )


def test_match_needs_vendor_and_product():
    entries = [WatchlistEntry("Apache", "Log4j")]
    assert wl.matches(_vuln("Apache Log4j2 remote code execution"), entries)
    assert not wl.matches(_vuln("Apache HTTP Server flaw"), entries)
    assert not wl.matches(_vuln("Log4j logging library bug"), entries)


def test_match_is_case_insensitive():
    entries = [WatchlistEntry("Citrix", "NetScaler")]
    assert wl.matches(_vuln("CITRIX NETSCALER ADC disclosure"), entries)


def test_add_dedupes_and_remove_works():
    entries = []
    entries = wl.add_entry(entries, WatchlistEntry("Apache", "Log4j"))
    entries = wl.add_entry(entries, WatchlistEntry("apache", "log4j"))
    assert len(entries) == 1
    entries = wl.remove_entry(entries, "Apache", "Log4j")
    assert entries == []


def test_save_load_round_trip(tmp_path):
    path = tmp_path / "watchlist.json"
    entries = [WatchlistEntry("Cisco", "IOS XE", note="routers")]
    wl.save_watchlist(path, entries)
    loaded = wl.load_watchlist(path)
    assert len(loaded) == 1
    assert loaded[0].vendor == "Cisco"
    assert loaded[0].product == "IOS XE"
    assert loaded[0].note == "routers"


def test_missing_file_loads_empty(tmp_path):
    assert wl.load_watchlist(tmp_path / "nope.json") == []


def test_example_watchlist_loads(tmp_path):
    from pathlib import Path

    entries = wl.load_watchlist(
        Path(__file__).resolve().parent.parent / "data" / "watchlist.example.json"
    )
    assert len(entries) >= 5
    assert any(e.vendor == "Apache" and e.product == "Log4j" for e in entries)
