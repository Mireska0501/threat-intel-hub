"""Shared fixtures: sample vulnerabilities, temp store, API test client."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from threat_intel_hub import cli as cli_module
from threat_intel_hub.models import Vulnerability
from threat_intel_hub.store import Store

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def sample_vulns() -> list[Vulnerability]:
    with open(ROOT / "data" / "sample_vulnerabilities.json", encoding="utf-8") as fh:
        data = json.load(fh)
    vulns = []
    for item in data["vulnerabilities"]:
        v = Vulnerability.from_dict(item)
        v.is_sample = True
        vulns.append(v)
    return vulns


@pytest.fixture()
def watchlist_entries():
    from threat_intel_hub import watchlist as wl

    return wl.load_watchlist(ROOT / "data" / "watchlist.example.json")


@pytest.fixture()
def store_with_samples(tmp_path, sample_vulns, watchlist_entries):
    db = tmp_path / "test.db"
    with Store(db) as store:
        for v in sample_vulns:
            cli_module._enrich(v, watchlist_entries)
            store.upsert(v)
        yield store
        # store closed by context manager on teardown


@pytest.fixture()
def api_client(tmp_path, store_with_samples, monkeypatch):
    """TestClient pointed at a temp DB preloaded with the sample CVEs."""
    from fastapi.testclient import TestClient

    from threat_intel_hub.api import app

    db_path = tmp_path / "test.db"
    # store_with_samples already created the DB at tmp_path/test.db
    wl_path = tmp_path / "watchlist.json"
    wl_path.write_text(
        json.dumps(
            {"entries": [{"vendor": "Apache", "product": "Log4j", "note": ""}]}
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("THREAT_INTEL_DB", str(db_path))
    monkeypatch.setenv("THREAT_INTEL_WATCHLIST", str(wl_path))
    with TestClient(app) as client:
        yield client
