"""Tests for the SQLite store, exporters and analytics."""

from threat_intel_hub.analytics import epss_bucket, risk_posture
from threat_intel_hub.exporters import export_csv, export_json
from threat_intel_hub.models import Vulnerability
from threat_intel_hub.store import Store


def test_store_upsert_and_get(tmp_path, sample_vulns):
    db = tmp_path / "s.db"
    with Store(db) as store:
        store.upsert(sample_vulns[0])
        got = store.get("CVE-2021-44228")
        assert got is not None
        assert got.title.startswith("Apache Log4j2")
        assert got.kev is True
        assert got.epss == 0.975
        assert store.get("CVE-2099-9999") is None


def test_store_upsert_updates(tmp_path, sample_vulns):
    db = tmp_path / "s.db"
    with Store(db) as store:
        v = sample_vulns[0]
        store.upsert(v)
        v2 = Vulnerability.from_dict({**v.to_dict(), "cvss_score": 9.0})
        store.upsert(v2)
        assert store.get(v.cve_id).cvss_score == 9.0
        assert store.count() == 1


def test_store_list_filters(store_with_samples):
    all_vulns = store_with_samples.list_all()
    assert len(all_vulns) == 12
    kev = store_with_samples.list_all(kev_only=True)
    assert len(kev) == 11
    assert all(v.kev for v in kev)
    critical = store_with_samples.list_all(severity="critical")
    assert len(critical) == 9
    assert all(v.cvss_severity == "Critical" for v in critical)
    high_epss = store_with_samples.list_all(min_epss=0.9)
    assert all((v.epss or 0) >= 0.9 for v in high_epss)
    assert len(high_epss) >= 5
    # Ordered by triage score descending
    scores = [v.triage_score for v in all_vulns]
    assert scores == sorted(scores, reverse=True)


def test_store_kev_and_epss_upsert(tmp_path):
    db = tmp_path / "s.db"
    with Store(db) as store:
        v = Vulnerability(cve_id="CVE-2099-0001", title="t", description="d")
        store.upsert(v)
        store.upsert_kev("CVE-2099-0001", "Vendor", "Product", "2024-01-01")
        store.upsert_epss("CVE-2099-0001", 0.5, 0.9)
        got = store.get("CVE-2099-0001")
        assert got.kev is True
        assert got.kev_date_added == "2024-01-01"
        assert got.epss == 0.5
        assert got.epss_percentile == 0.9
        assert store.kev_ids() == {"CVE-2099-0001"}


def test_export_json_and_csv(tmp_path, store_with_samples):
    vulns = store_with_samples.list_all()
    json_path = tmp_path / "out.json"
    csv_path = tmp_path / "out.csv"
    assert export_json(vulns, json_path) == 12
    assert export_csv(vulns, csv_path) == 12
    import csv as csv_module
    import json as json_module

    data = json_module.loads(json_path.read_text())
    assert len(data) == 12
    assert data[0]["cve_id"].startswith("CVE-")
    with open(csv_path, newline="") as fh:
        rows = list(csv_module.DictReader(fh))
    assert len(rows) == 12
    assert rows[0]["cve_id"].startswith("CVE-")
    assert "triage_score" in rows[0]


def test_epss_buckets():
    assert epss_bucket(None) == "unknown"
    assert epss_bucket(0.95) == ">=0.9"
    assert epss_bucket(0.9) == ">=0.9"
    assert epss_bucket(0.5) == "0.5-0.9"
    assert epss_bucket(0.1) == "0.1-0.5"
    assert epss_bucket(0.05) == "<0.1"


def test_risk_posture_counts(store_with_samples):
    vulns = store_with_samples.list_all()
    posture = risk_posture(vulns)
    assert posture["total"] == 12
    assert posture["kev_count"] == 11
    assert posture["kev_pct"] == 91.7
    assert posture["by_severity"] == {"Critical": 9, "High": 2, "Medium": 1}
    assert posture["critical_or_high"] == posture["by_priority"]["Critical"] + posture["by_priority"]["High"]
    assert sum(posture["epss_buckets"].values()) == 12
    assert posture["top_cwes"][0]["count"] >= 2
    assert posture["by_month"]["2024-03"] == 2  # 27198 and 3094
