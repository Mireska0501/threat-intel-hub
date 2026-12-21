"""API tests via TestClient against a temp DB (no network)."""


def test_list_vulnerabilities(api_client):
    r = api_client.get("/api/vulnerabilities")
    assert r.status_code == 200
    data = r.json()
    assert len(data) == 12
    assert data[0]["triage_score"] is not None


def test_list_filters(api_client):
    r = api_client.get("/api/vulnerabilities", params={"kev_only": "true"})
    assert len(r.json()) == 11
    r = api_client.get("/api/vulnerabilities", params={"severity": "medium"})
    assert len(r.json()) == 1
    assert r.json()[0]["cve_id"] == "CVE-2023-48795"
    r = api_client.get("/api/vulnerabilities", params={"min_epss": 0.9})
    assert all((v["epss"] or 0) >= 0.9 for v in r.json())
    r = api_client.get("/api/vulnerabilities", params={"watchlist_only": "true"})
    assert len(r.json()) == 1
    assert r.json()[0]["cve_id"] == "CVE-2021-44228"


def test_get_vulnerability_detail(api_client):
    r = api_client.get("/api/vulnerabilities/CVE-2021-44228")
    assert r.status_code == 200
    d = r.json()
    assert d["triage"]["score"] == 99.5
    assert d["triage"]["priority"] == "Critical"
    assert d["triage"]["breakdown"]["kev"] == 30.0
    assert d["remediation"]["source"] == "template"
    assert len(d["remediation"]["steps"]) == 4
    assert any(t["technique_id"] == "T1059" for t in d["attack_techniques"])
    assert d["watchlist_matches"] == ["Apache:Log4j"]


def test_get_vulnerability_404(api_client):
    r = api_client.get("/api/vulnerabilities/CVE-2099-9999")
    assert r.status_code == 404


def test_analytics(api_client):
    r = api_client.get("/api/analytics")
    assert r.status_code == 200
    d = r.json()
    assert d["total"] == 12
    assert d["kev_count"] == 11
    assert d["by_severity"]["Critical"] == 9


def test_watchlist_crud(api_client):
    r = api_client.get("/api/watchlist")
    assert len(r.json()["entries"]) == 1
    r = api_client.post(
        "/api/watchlist",
        json={"vendor": "Citrix", "product": "NetScaler", "note": "edge"},
    )
    assert r.status_code == 201
    assert len(r.json()["entries"]) == 2
    r = api_client.post("/api/watchlist", json={"vendor": "Citrix"})
    assert r.status_code == 422


def test_export_json(api_client):
    r = api_client.get("/api/export", params={"format": "json"})
    assert r.status_code == 200
    assert len(r.json()) == 12


def test_export_csv(api_client):
    r = api_client.get("/api/export", params={"format": "csv"})
    assert r.status_code == 200
    assert "cve_id" in r.text
    assert "CVE-2021-44228" in r.text


def test_dashboard_index(api_client):
    r = api_client.get("/")
    assert r.status_code == 200
    assert "Threat Intel" in r.text
