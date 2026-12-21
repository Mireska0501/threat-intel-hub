"""Fetchers for the free public feeds. All need internet; none needs a key
except NVD, where a key is optional and only raises the rate limit.

- NVD API 2.0: without a key, 5 requests per 30 seconds — we sleep 6s
  between requests when no key is set. With NVD_API_KEY set, 50 per 30s.
- CISA KEV: free JSON feed, no key.
- FIRST EPSS: free API, no key, batch lookup of up to 100 CVEs per call.

Every fetcher raises FetchError with a human-readable message on failure
instead of returning invented data. Parsing functions are kept separate
from HTTP so tests can exercise them on saved sample responses.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

import httpx

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

# NVD without a key: 5 requests / 30 s. Sleep 6 s between calls to stay
# inside the limit. With a key: 50 / 30 s, 1 s is plenty.
NVD_DELAY_NO_KEY = 6.0
NVD_DELAY_WITH_KEY = 1.0

TIMEOUT = 30.0
MAX_RETRIES = 3


class FetchError(Exception):
    """Raised when a feed cannot be fetched or parsed."""


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _get_json(url: str, params: dict | None = None, headers: dict | None = None) -> dict:
    last_exc: Exception | None = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as client:
                resp = client.get(url, params=params, headers=headers or {})
            if resp.status_code == 403:
                raise FetchError(
                    f"{url} returned 403 (rate limited or blocked). "
                    "For NVD, set NVD_API_KEY or wait and retry."
                )
            if resp.status_code == 429:
                raise FetchError(f"{url} returned 429 (rate limited). Wait and retry.")
            resp.raise_for_status()
            return resp.json()
        except FetchError:
            raise
        except (httpx.HTTPError, ValueError) as exc:
            last_exc = exc
            if attempt < MAX_RETRIES:
                time.sleep(2 * attempt)
    raise FetchError(f"Failed to fetch {url} after {MAX_RETRIES} tries: {last_exc}")


# ---------------------------------------------------------------- NVD ---
def parse_nvd_response(data: dict) -> list[dict]:
    """Parse an NVD API 2.0 response into plain vulnerability dicts."""
    vulns: list[dict] = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id:
            continue
        descriptions = cve.get("descriptions", [])
        description = next(
            (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
            descriptions[0].get("value", "") if descriptions else "",
        )
        title = description.split(".")[0].strip()[:160] if description else cve_id
        cvss_score, cvss_severity = _best_cvss(cve.get("metrics", {}))
        cwe_ids = [
            d.get("value", "")
            for d in cve.get("weaknesses", [])
            for d in d.get("description", [])
            if d.get("value", "").startswith("CWE-")
        ]
        references = [
            r.get("url", "") for r in cve.get("references", []) if r.get("url")
        ]
        vulns.append(
            {
                "cve_id": cve_id,
                "title": title,
                "description": description,
                "cvss_score": cvss_score,
                "cvss_severity": cvss_severity,
                "cwe_ids": sorted(set(cwe_ids)),
                "published": (cve.get("published") or "")[:10] or None,
                "references": references,
            }
        )
    return vulns


def _best_cvss(metrics: dict) -> tuple[float | None, str | None]:
    """Prefer CVSS v3.1, then v3.0, then v2. Returns (score, severity)."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if entries:
            data = entries[0].get("cvssData", {})
            score = data.get("baseScore")
            severity = data.get("baseSeverity")
            if score is not None:
                return float(score), (severity or None)
    return None, None


def fetch_nvd(
    cve_ids: list[str] | None = None,
    limit: int = 20,
    api_key: str | None = None,
) -> list[dict]:
    """Fetch CVEs from NVD. One request per CVE when cve_ids is given,
    otherwise one request for the most recent `limit` CVEs."""
    headers = {"apiKey": api_key} if api_key else {}
    delay = NVD_DELAY_WITH_KEY if api_key else NVD_DELAY_NO_KEY
    results: list[dict] = []
    if cve_ids:
        for i, cve_id in enumerate(cve_ids):
            if i > 0:
                time.sleep(delay)
            data = _get_json(NVD_URL, params={"cveId": cve_id}, headers=headers)
            results.extend(parse_nvd_response(data))
    else:
        data = _get_json(
            NVD_URL, params={"resultsPerPage": limit, "startIndex": 0}, headers=headers
        )
        results.extend(parse_nvd_response(data))
    return results


# ---------------------------------------------------------------- KEV ---
def parse_kev_response(data: dict) -> list[dict]:
    """Parse the CISA KEV JSON feed into plain dicts."""
    entries: list[dict] = []
    for item in data.get("vulnerabilities", []):
        cve_id = item.get("cveID", "")
        if not cve_id:
            continue
        entries.append(
            {
                "cve_id": cve_id,
                "vendor": item.get("vendorProject", ""),
                "product": item.get("product", ""),
                "date_added": item.get("dateAdded", ""),
                "due_date": item.get("dueDate", ""),
                "description": item.get("shortDescription", ""),
            }
        )
    return entries


def fetch_kev() -> list[dict]:
    return parse_kev_response(_get_json(KEV_URL))


# --------------------------------------------------------------- EPSS ---
def parse_epss_response(data: dict) -> list[dict]:
    """Parse the FIRST EPSS API response into plain dicts."""
    entries: list[dict] = []
    for item in data.get("data", []):
        cve_id = item.get("cve", "")
        if not cve_id:
            continue
        try:
            epss = float(item.get("epss", 0))
            percentile = float(item.get("percentile", 0))
        except (TypeError, ValueError):
            continue
        entries.append({"cve_id": cve_id, "epss": epss, "percentile": percentile})
    return entries


def fetch_epss(cve_ids: list[str]) -> list[dict]:
    """Batch EPSS lookup (up to 100 CVEs per call, free, no key)."""
    results: list[dict] = []
    for i in range(0, len(cve_ids), 100):
        batch = cve_ids[i : i + 100]
        data = _get_json(EPSS_URL, params={"cve": ",".join(batch)})
        results.extend(parse_epss_response(data))
    return results
