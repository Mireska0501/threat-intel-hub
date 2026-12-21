"""Watchlist: a JSON file of vendor/product pairs to watch.

The watchlist is a plain JSON file — no accounts, no server. Share it with
a team by committing the file to a repo or sending the file. Matching is
case-insensitive substring matching against a vulnerability's description,
references and KEV vendor/product text: a CVE matches when the vendor and
the product both appear in that text.
"""

from __future__ import annotations

import json
from pathlib import Path

from .models import Vulnerability, WatchlistEntry


def load_watchlist(path: str | Path) -> list[WatchlistEntry]:
    """Load a watchlist JSON file. Missing file -> empty watchlist."""
    path = Path(path)
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    entries = data.get("entries", data) if isinstance(data, dict) else data
    return [WatchlistEntry.from_dict(e) for e in entries]


def save_watchlist(path: str | Path, entries: list[WatchlistEntry]) -> None:
    """Save a watchlist as JSON (human-readable, shareable)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"entries": [e.to_dict() for e in entries]}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
        fh.write("\n")


def add_entry(entries: list[WatchlistEntry], entry: WatchlistEntry) -> list[WatchlistEntry]:
    """Add an entry; returns the updated list (no duplicates)."""
    if not any(
        e.vendor.lower() == entry.vendor.lower()
        and e.product.lower() == entry.product.lower()
        for e in entries
    ):
        entries.append(entry)
    return entries


def remove_entry(entries: list[WatchlistEntry], vendor: str, product: str) -> list[WatchlistEntry]:
    """Remove an entry by vendor/product; returns the updated list."""
    return [
        e
        for e in entries
        if not (
            e.vendor.lower() == vendor.lower()
            and e.product.lower() == product.lower()
        )
    ]


def matches(vuln: Vulnerability, entries: list[WatchlistEntry]) -> list[WatchlistEntry]:
    """Return the watchlist entries a vulnerability matches.

    A match needs BOTH vendor and product to appear (case-insensitive) in
    the combined text of the description, references and CVE ID.
    """
    haystack = " ".join(
        [vuln.description, vuln.title, vuln.cve_id, *vuln.references]
    ).lower()
    hits: list[WatchlistEntry] = []
    for entry in entries:
        if entry.vendor.lower() in haystack and entry.product.lower() in haystack:
            hits.append(entry)
    return hits


def is_watched(vuln: Vulnerability, entries: list[WatchlistEntry]) -> bool:
    return bool(matches(vuln, entries))
