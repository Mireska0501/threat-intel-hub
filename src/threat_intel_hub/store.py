"""SQLite cache store. No secrets are ever stored here.

Tables:
  vulnerabilities — one row per CVE, enriched fields included
  kev             — CISA KEV entries (cve_id, vendor, product, date_added)
  epss            — EPSS scores (cve_id, epss, percentile)
  fetch_runs      — one row per fetch run (source, fetched_at, rows, status)
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .models import Vulnerability

SCHEMA = """
CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    cvss_score REAL,
    cvss_severity TEXT,
    cwe_ids TEXT NOT NULL DEFAULT '[]',
    published TEXT,
    refs TEXT NOT NULL DEFAULT '[]',
    kev INTEGER NOT NULL DEFAULT 0,
    kev_date_added TEXT,
    epss REAL,
    epss_percentile REAL,
    triage_score REAL,
    triage_priority TEXT,
    is_sample INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS kev (
    cve_id TEXT PRIMARY KEY,
    vendor TEXT,
    product TEXT,
    date_added TEXT
);
CREATE TABLE IF NOT EXISTS epss (
    cve_id TEXT PRIMARY KEY,
    epss REAL,
    percentile REAL
);
CREATE TABLE IF NOT EXISTS fetch_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    rows INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL
);
"""


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- vulnerabilities -------------------------------------------------
    def upsert(self, vuln: Vulnerability) -> None:
        self.conn.execute(
            """INSERT INTO vulnerabilities
               (cve_id, title, description, cvss_score, cvss_severity, cwe_ids,
                published, refs, kev, kev_date_added, epss, epss_percentile,
                triage_score, triage_priority, is_sample)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(cve_id) DO UPDATE SET
                 title=excluded.title, description=excluded.description,
                 cvss_score=excluded.cvss_score, cvss_severity=excluded.cvss_severity,
                 cwe_ids=excluded.cwe_ids, published=excluded.published,
                 refs=excluded.refs, kev=excluded.kev,
                 kev_date_added=excluded.kev_date_added, epss=excluded.epss,
                 epss_percentile=excluded.epss_percentile,
                 triage_score=excluded.triage_score,
                 triage_priority=excluded.triage_priority,
                 is_sample=excluded.is_sample""",
            (
                vuln.cve_id,
                vuln.title,
                vuln.description,
                vuln.cvss_score,
                vuln.cvss_severity,
                json.dumps(vuln.cwe_ids),
                vuln.published,
                json.dumps(vuln.references),
                1 if vuln.kev else 0,
                vuln.kev_date_added,
                vuln.epss,
                vuln.epss_percentile,
                vuln.triage_score,
                vuln.triage_priority,
                1 if vuln.is_sample else 0,
            ),
        )
        self.conn.commit()

    def get(self, cve_id: str) -> Vulnerability | None:
        row = self.conn.execute(
            "SELECT * FROM vulnerabilities WHERE cve_id = ?", (cve_id.upper(),)
        ).fetchone()
        return _row_to_vuln(row) if row else None

    def list_all(
        self,
        severity: str | None = None,
        kev_only: bool = False,
        watchlist_only: bool = False,
        min_epss: float | None = None,
        min_triage: float | None = None,
    ) -> list[Vulnerability]:
        query = "SELECT * FROM vulnerabilities WHERE 1=1"
        params: list = []
        if severity:
            query += " AND cvss_severity = ?"
            params.append(severity.capitalize())
        if kev_only:
            query += " AND kev = 1"
        if min_epss is not None:
            query += " AND epss >= ?"
            params.append(min_epss)
        if min_triage is not None:
            query += " AND triage_score >= ?"
            params.append(min_triage)
        query += " ORDER BY COALESCE(triage_score, 0) DESC, cvss_score DESC"
        rows = self.conn.execute(query, params).fetchall()
        vulns = [_row_to_vuln(r) for r in rows]
        if watchlist_only:
            # Watchlist matching needs the watchlist; filtered by caller.
            # This flag is a no-op here — CLI/API apply watchlist filtering
            # after loading, using watchlist.match().
            pass
        return vulns

    def count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]

    # -- KEV / EPSS ------------------------------------------------------
    def upsert_kev(self, cve_id: str, vendor: str, product: str, date_added: str) -> None:
        self.conn.execute(
            """INSERT INTO kev (cve_id, vendor, product, date_added)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(cve_id) DO UPDATE SET
                 vendor=excluded.vendor, product=excluded.product,
                 date_added=excluded.date_added""",
            (cve_id, vendor, product, date_added),
        )
        self.conn.execute(
            "UPDATE vulnerabilities SET kev = 1, kev_date_added = ? WHERE cve_id = ?",
            (date_added, cve_id),
        )
        self.conn.commit()

    def upsert_epss(self, cve_id: str, epss: float, percentile: float) -> None:
        self.conn.execute(
            """INSERT INTO epss (cve_id, epss, percentile) VALUES (?, ?, ?)
               ON CONFLICT(cve_id) DO UPDATE SET
                 epss=excluded.epss, percentile=excluded.percentile""",
            (cve_id, epss, percentile),
        )
        self.conn.execute(
            "UPDATE vulnerabilities SET epss = ?, epss_percentile = ? WHERE cve_id = ?",
            (epss, percentile, cve_id),
        )
        self.conn.commit()

    def kev_ids(self) -> set[str]:
        return {
            r[0] for r in self.conn.execute("SELECT cve_id FROM kev").fetchall()
        }

    # -- fetch runs ------------------------------------------------------
    def record_fetch(self, source: str, fetched_at: str, rows: int, status: str) -> None:
        self.conn.execute(
            "INSERT INTO fetch_runs (source, fetched_at, rows, status) VALUES (?, ?, ?, ?)",
            (source, fetched_at, rows, status),
        )
        self.conn.commit()

    def last_fetch(self, source: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM fetch_runs WHERE source = ? ORDER BY id DESC LIMIT 1",
            (source,),
        ).fetchone()
        return dict(row) if row else None


def _row_to_vuln(row: sqlite3.Row) -> Vulnerability:
    return Vulnerability(
        cve_id=row["cve_id"],
        title=row["title"],
        description=row["description"],
        cvss_score=row["cvss_score"],
        cvss_severity=row["cvss_severity"],
        cwe_ids=json.loads(row["cwe_ids"] or "[]"),
        published=row["published"],
        references=json.loads(row["refs"] or "[]"),
        kev=bool(row["kev"]),
        kev_date_added=row["kev_date_added"],
        epss=row["epss"],
        epss_percentile=row["epss_percentile"],
        triage_score=row["triage_score"],
        triage_priority=row["triage_priority"],
        is_sample=bool(row["is_sample"]),
    )
