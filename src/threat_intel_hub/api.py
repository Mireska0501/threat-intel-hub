"""FastAPI app + static dashboard.

Endpoints:
  GET  /api/vulnerabilities?severity=&kev_only=&watchlist_only=&min_epss=&min_triage=
  GET  /api/vulnerabilities/{cve_id}
  GET  /api/analytics
  GET  /api/watchlist
  POST /api/watchlist        {"vendor": ..., "product": ..., "version": ..., "note": ...}
  GET  /api/export?format=csv|json
  GET  /                      dashboard (static files from dashboard/)

The database path comes from THREAT_INTEL_DB (default threat_intel.db)
and the watchlist from THREAT_INTEL_WATCHLIST (default watchlist.json),
so the CLI `serve` command and the tests can point the API at any store.
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import attack, watchlist as wl
from .analytics import risk_posture
from .exporters import export_csv, export_json
from .ioc import extract_from_vulnerability
from .models import Vulnerability, WatchlistEntry
from .remediation import plan_for
from .store import Store
from .triage import triage

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DASHBOARD_DIR = BASE_DIR / "dashboard"

app = FastAPI(title="threat-intel-hub", version="0.1.0")


def _db_path() -> str:
    return os.environ.get("THREAT_INTEL_DB", "threat_intel.db")


def _watchlist_path() -> str:
    return os.environ.get("THREAT_INTEL_WATCHLIST", "watchlist.json")


def _entries() -> list[WatchlistEntry]:
    return wl.load_watchlist(_watchlist_path())


def _enrich(v: Vulnerability) -> Vulnerability:
    attack.enrich_attack(v)
    v.iocs = extract_from_vulnerability(v.description, v.references)
    return v


def _detail(v: Vulnerability) -> dict:
    entries = _entries()
    _enrich(v)
    result = triage(v, watchlist_match=wl.is_watched(v, entries))
    steps, source = plan_for(v, generate=False)
    data = v.to_dict()
    data["triage"] = {
        "score": result.score,
        "priority": result.priority,
        "breakdown": result.breakdown,
        "reasons": result.reasons,
    }
    data["watchlist_matches"] = [e.label() for e in wl.matches(v, entries)]
    data["remediation"] = {
        "source": source,
        "steps": [{"phase": s.phase, "text": s.text} for s in steps],
    }
    return data


@app.get("/api/vulnerabilities")
def list_vulnerabilities(
    severity: str | None = None,
    kev_only: bool = False,
    watchlist_only: bool = False,
    min_epss: float | None = None,
    min_triage: float | None = None,
):
    with Store(_db_path()) as store:
        vulns = store.list_all(
            severity=severity, kev_only=kev_only, min_epss=min_epss, min_triage=min_triage
        )
    if watchlist_only:
        entries = _entries()
        vulns = [v for v in vulns if wl.is_watched(v, entries)]
    return [_enrich(v).to_dict() for v in vulns]


@app.get("/api/vulnerabilities/{cve_id}")
def get_vulnerability(cve_id: str):
    with Store(_db_path()) as store:
        v = store.get(cve_id)
    if v is None:
        raise HTTPException(status_code=404, detail=f"{cve_id} not found")
    return _detail(v)


@app.get("/api/analytics")
def get_analytics(watchlist_only: bool = False):
    with Store(_db_path()) as store:
        vulns = store.list_all()
    if watchlist_only:
        entries = _entries()
        vulns = [v for v in vulns if wl.is_watched(v, entries)]
    return risk_posture(vulns)


@app.get("/api/watchlist")
def get_watchlist():
    return {"entries": [e.to_dict() for e in _entries()]}


@app.post("/api/watchlist", status_code=201)
def add_watchlist_entry(payload: dict):
    vendor = (payload.get("vendor") or "").strip()
    product = (payload.get("product") or "").strip()
    if not vendor or not product:
        raise HTTPException(status_code=422, detail="vendor and product are required")
    entries = _entries()
    entries = wl.add_entry(
        entries,
        WatchlistEntry(vendor, product, payload.get("version"), payload.get("note", "")),
    )
    wl.save_watchlist(_watchlist_path(), entries)
    return {"entries": [e.to_dict() for e in entries]}


@app.get("/api/export")
def export_vulnerabilities(
    format: str = Query("json", pattern="^(csv|json)$"),
    severity: str | None = None,
    kev_only: bool = False,
):
    import tempfile

    with Store(_db_path()) as store:
        vulns = store.list_all(severity=severity, kev_only=kev_only)
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=f".{format}")
    tmp.close()
    if format == "csv":
        export_csv(vulns, tmp.name)
        return FileResponse(tmp.name, media_type="text/csv", filename="vulnerabilities.csv")
    export_json(vulns, tmp.name)
    return FileResponse(tmp.name, media_type="application/json", filename="vulnerabilities.json")


@app.get("/")
def dashboard_index():
    index = DASHBOARD_DIR / "index.html"
    if index.exists():
        return FileResponse(index)
    return JSONResponse({"detail": "dashboard not found"}, status_code=404)


if DASHBOARD_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(DASHBOARD_DIR)), name="static")
