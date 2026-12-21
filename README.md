# Threat Intel Hub

An AI-assisted Threat Intelligence Platform: CVEs, CISA KEV, EPSS scores and
MITRE ATT&CK in one place, with deterministic triage, remediation plans,
watchlists and risk-posture analytics. Python + FastAPI + SQLite + a small
vanilla-JS dashboard.

## Read this first — what this is and is not

- **Live data needs internet.** The core feeds are free and need no API key
  (see below), but nothing here works offline except the sample data.
- **NVD without a key is rate-limited: 5 requests per 30 seconds.** The
  fetcher sleeps 6 seconds between NVD calls when no key is set. Set
  `NVD_API_KEY` (free from NVD) to raise the limit to 50 per 30 seconds.
- **EPSS and CISA KEV are free** — no key, no account.
- **ATT&CK data is a curated subset**, not the full MITRE ATT&CK dataset
  (which ships as a large STIX bundle). `data/attack_mapping.json` maps
  common CWEs to techniques; extend it by adding your own mappings.
- **Triage is deterministic rule-based scoring, not an ML model.** The
  formula is public and reproducible by hand (see below).
- **DeepSeek generation is optional and paid.** The key comes only from
  the `DEEPSEEK_API_KEY` environment variable. Without it, the template
  remediation plan is used and the CLI says so.
- **Sample data is labelled SAMPLE.** The 12 CVEs in
  `data/sample_vulnerabilities.json` are real public CVE IDs with real
  public summaries, but their EPSS/KEV values there are illustrative —
  never present sample scores as live intelligence.
- **This is a portfolio / learning project, not a commercial
  threat-intel feed.** Verify anything you act on against the primary
  sources linked in each CVE's references.

## Data sources

| Source | What it gives | Key needed? |
|---|---|---|
| NVD API 2.0 (`services.nvd.nist.gov`) | CVE details, CVSS, CWE, references | No (5 req/30 s); `NVD_API_KEY` raises the limit |
| CISA KEV (`cisa.gov/.../known_exploited_vulnerabilities.json`) | Known-exploited vulnerabilities | No |
| FIRST EPSS (`api.first.org/data/v1/epss`) | Exploitation probability + percentile | No |
| MITRE ATT&CK | Technique IDs, names, tactics | No — curated local subset |

## Triage scoring (deterministic)

```
score = CVSS × 4 (0–40) + KEV 30 + EPSS × 20 (0–20) + watchlist 10
Critical ≥ 80 · High ≥ 60 · Medium ≥ 40 · Low < 40
```

A CVE in the CISA KEV catalog gets +30 because it is known to be exploited
in the wild. EPSS contributes up to 20 points by predicted exploitation
probability. A match against your watchlist adds 10. Missing inputs score
zero for their component and are reported in the triage reasons.

## Install

Requires Python 3.10+.

```
git clone https://github.com/Mireska0501/threat-intel-hub.git
cd threat-intel-hub
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

## Usage

```
# Try it with sample data (no internet needed)
cp data/watchlist.example.json watchlist.json   # example watchlist (optional)
python -m threat_intel_hub load-sample
python -m threat_intel_hub list
python -m threat_intel_hub triage CVE-2021-44228

# Fetch live data (needs internet)
python -m threat_intel_hub fetch --kev
python -m threat_intel_hub fetch --cve CVE-2024-21893
python -m threat_intel_hub fetch --limit 20
python -m threat_intel_hub fetch --epss

# List, filter, inspect
python -m threat_intel_hub list --kev-only
python -m threat_intel_hub list --min-epss 0.5 --format json
python -m threat_intel_hub show CVE-2023-4966

# Watchlist (the example file was already copied above)
python -m threat_intel_hub watchlist list
python -m threat_intel_hub watchlist add --vendor Apache --product Log4j
python -m threat_intel_hub list --watchlist-only

# Export and analytics
python -m threat_intel_hub export --format csv --output vulns.csv
python -m threat_intel_hub export --format json --output vulns.json
python -m threat_intel_hub analytics

# Web dashboard + API (http://127.0.0.1:8000)
python -m threat_intel_hub serve
```

Real output on the sample data:

```
$ python -m threat_intel_hub triage CVE-2021-44228
CVE-2021-44228: triage 99.5/100 — Critical
Breakdown: cvss=40.0, kev=30.0, epss=19.5, watchlist=10.0
  - CVSS 10.0 is critical severity.
  - Listed in the CISA Known Exploited Vulnerabilities catalog.
  - EPSS 0.975 means a high predicted exploitation probability.
  - Matches an entry on your watchlist.
Remediation plan (source: template):
  [patch] Upgrade to the fixed version named in the vendor advisory; never deserialize untrusted data; use signed/validated formats instead.
  [workaround] Block the deserialization endpoint at the network layer and restrict the service account's permissions.
  [detect] Look for serialized payloads in requests and unexpected object creation / code execution on the host.
  [verify] Send the original payload after patching and confirm it is rejected.
```

## Optional: generate remediation plans with DeepSeek Flash

By default the remediation plan is a template chosen by CWE family. With
`--generate` it sends the CVE's own data to DeepSeek Flash
(`deepseek-flash`) and asks for a grounded plan that cites the CVE ID and
says "not stated in the CVE" instead of inventing a patch version.

```
export DEEPSEEK_API_KEY=<redacted>
python -m threat_intel_hub triage CVE-2023-4966 --generate
```

- **API use is paid** (DeepSeek API billing); the web/app chat at
  chat.deepseek.com is free, the API is not.
- **No key in the repo** — the key comes from the `DEEPSEEK_API_KEY`
  environment variable only. Without it, `--generate` falls back to the
  template plan and says so.

## API

| Endpoint | Description |
|---|---|
| `GET /api/vulnerabilities?severity=&kev_only=&watchlist_only=&min_epss=&min_triage=` | List CVEs with filters |
| `GET /api/vulnerabilities/{cve_id}` | CVE detail: triage, remediation, IoCs, ATT&CK |
| `GET /api/analytics` | Risk-posture aggregates |
| `GET /api/watchlist` · `POST /api/watchlist` | Watchlist entries |
| `GET /api/export?format=csv\|json` | Download the current set |
| `GET /` | Dashboard (static HTML/JS) |

## Watchlist sharing

The watchlist is a plain JSON file (`watchlist.json`). Share it with your
team by committing it to a repo or sending the file — no accounts, no
server. Matching is case-insensitive: a CVE matches when both vendor and
product appear in its description, title or references.

## Project layout

```
src/threat_intel_hub/
  models.py       dataclasses: Vulnerability, TriageResult, IoC, WatchlistEntry
  fetchers.py     NVD / CISA KEV / FIRST EPSS clients (httpx, retries, rate-limit aware)
  store.py        SQLite cache (vulnerabilities, kev, epss, fetch_runs)
  triage.py       deterministic scoring — the formula above
  ioc.py          regex extraction of IPs, domains, URLs, hashes
  remediation.py  CWE-family template plans + optional DeepSeek generator
  attack.py       curated MITRE ATT&CK enrichment from data files
  watchlist.py    JSON watchlist load/save/match
  exporters.py    CSV / JSON export
  analytics.py    risk-posture aggregates
  cli.py          fetch / list / show / triage / watchlist / export / analytics / serve
  api.py          FastAPI app + dashboard
dashboard/
  index.html      dashboard shell (6 views)
  app.js          vanilla JS calling the API
data/
  sample_vulnerabilities.json   12 real public CVEs, SAMPLE values
  attack_mapping.json           CWE -> ATT&CK technique IDs (curated subset)
  techniques.json               ATT&CK technique details (curated subset)
  watchlist.example.json        example watchlist to copy and edit
tests/            pytest suite (mocked HTTP — no network in tests)
```

## Tests

```
pip install -r requirements.txt
PYTHONPATH=src python -m pytest -q
```

Tests cover the triage formula (including boundaries), IoC extraction,
remediation templates, watchlist matching, exporters, analytics counts,
the CLI end to end on the fixture DB, the API via TestClient, and fetcher
parsing from saved sample responses. No test touches the network.

## License

MIT — see `LICENSE`.
