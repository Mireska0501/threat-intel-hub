"""Exporters (CSV / JSON). Pure functions over lists of Vulnerability
objects — no I/O except writing the export file.
"""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

from .models import Vulnerability

CSV_FIELDS = [
    "cve_id",
    "title",
    "cvss_score",
    "cvss_severity",
    "kev",
    "epss",
    "epss_percentile",
    "triage_score",
    "triage_priority",
    "cwe_ids",
    "published",
    "references",
]


def export_json(vulns: list[Vulnerability], path: str | Path) -> int:
    """Write vulnerabilities as JSON. Returns the number written."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump([v.to_dict() for v in vulns], fh, indent=2)
        fh.write("\n")
    return len(vulns)


def export_csv(vulns: list[Vulnerability], path: str | Path) -> int:
    """Write vulnerabilities as CSV. Returns the number written."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for v in vulns:
            writer.writerow(
                {
                    "cve_id": v.cve_id,
                    "title": v.title,
                    "cvss_score": v.cvss_score,
                    "cvss_severity": v.cvss_severity,
                    "kev": int(v.kev),
                    "epss": v.epss,
                    "epss_percentile": v.epss_percentile,
                    "triage_score": v.triage_score,
                    "triage_priority": v.triage_priority,
                    "cwe_ids": ";".join(v.cwe_ids),
                    "published": v.published,
                    "references": ";".join(v.references),
                }
            )
    return len(vulns)
