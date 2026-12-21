"""Command-line interface for threat-intel-hub.

    threat-intel-hub load-sample [--db FILE]
    threat-intel-hub fetch [--kev] [--epss] [--cve CVE-...] [--limit N] [--db FILE]
    threat-intel-hub list [--severity S] [--kev-only] [--watchlist-only]
                          [--min-epss F] [--format table|json] [--db FILE]
    threat-intel-hub show CVE-... [--db FILE]
    threat-intel-hub triage CVE-... [--generate] [--db FILE]
    threat-intel-hub watchlist add|remove|list [--watchlist FILE]
    threat-intel-hub export --format csv|json --output FILE [--db FILE]
    threat-intel-hub analytics [--watchlist-only] [--db FILE]
    threat-intel-hub serve [--host H] [--port P] [--db FILE]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import attack, fetchers, watchlist as wl
from .analytics import risk_posture
from .exporters import export_csv, export_json
from .ioc import extract_from_vulnerability
from .models import Vulnerability
from .remediation import plan_for
from .store import Store
from .triage import apply_triage, triage

DEFAULT_DB = "threat_intel.db"
DEFAULT_WATCHLIST = "watchlist.json"
SAMPLE_FILE = Path(__file__).resolve().parent.parent.parent / "data" / "sample_vulnerabilities.json"


def _store(args) -> Store:
    return Store(args.db)


def _watchlist(args) -> list:
    path = getattr(args, "watchlist", None) or DEFAULT_WATCHLIST
    return wl.load_watchlist(path)


def _enrich(vuln: Vulnerability, entries: list) -> Vulnerability:
    attack.enrich_attack(vuln)
    vuln.iocs = extract_from_vulnerability(vuln.description, vuln.references)
    apply_triage(vuln, watchlist_match=wl.is_watched(vuln, entries))
    return vuln


def _load_sample_file() -> list[Vulnerability]:
    with open(SAMPLE_FILE, encoding="utf-8") as fh:
        data = json.load(fh)
    vulns = []
    for item in data.get("vulnerabilities", []):
        v = Vulnerability.from_dict(item)
        v.is_sample = True
        vulns.append(v)
    return vulns


# ---------------------------------------------------------------- commands
def cmd_load_sample(args) -> int:
    entries = _watchlist(args)
    vulns = _load_sample_file()
    with _store(args) as store:
        for v in vulns:
            _enrich(v, entries)
            store.upsert(v)
    print(f"Loaded {len(vulns)} sample vulnerabilities into {args.db} (labelled SAMPLE).")
    return 0


def cmd_fetch(args) -> int:
    api_key = os.environ.get("NVD_API_KEY")
    with _store(args) as store:
        if args.kev or (not args.cve and not args.epss):
            try:
                entries = fetchers.fetch_kev()
            except fetchers.FetchError as exc:
                print(f"KEV fetch failed: {exc}", file=sys.stderr)
                return 1
            for e in entries:
                store.upsert_kev(e["cve_id"], e["vendor"], e["product"], e["date_added"])
            store.record_fetch("kev", fetchers._utcnow(), len(entries), "ok")
            print(f"KEV: {len(entries)} entries in the catalog.")
        if args.cve or args.limit:
            try:
                items = fetchers.fetch_nvd(
                    cve_ids=[args.cve] if args.cve else None,
                    limit=args.limit,
                    api_key=api_key,
                )
            except fetchers.FetchError as exc:
                print(f"NVD fetch failed: {exc}", file=sys.stderr)
                return 1
            entries = _watchlist(args)
            for item in items:
                v = Vulnerability.from_dict(item)
                _enrich(v, entries)
                store.upsert(v)
            store.record_fetch("nvd", fetchers._utcnow(), len(items), "ok")
            print(f"NVD: fetched {len(items)} CVE(s).")
        if args.epss:
            ids = [v.cve_id for v in store.list_all()]
            if not ids:
                print("No CVEs in the store yet — fetch NVD data first.")
                return 0
            try:
                scores = fetchers.fetch_epss(ids)
            except fetchers.FetchError as exc:
                print(f"EPSS fetch failed: {exc}", file=sys.stderr)
                return 1
            for s in scores:
                store.upsert_epss(s["cve_id"], s["epss"], s["percentile"])
            store.record_fetch("epss", fetchers._utcnow(), len(scores), "ok")
            print(f"EPSS: scored {len(scores)} CVE(s).")
    return 0


def _filtered(args, store: Store) -> list[Vulnerability]:
    vulns = store.list_all(
        severity=args.severity,
        kev_only=args.kev_only,
        min_epss=args.min_epss,
    )
    if args.watchlist_only:
        entries = _watchlist(args)
        vulns = [v for v in vulns if wl.is_watched(v, entries)]
    return vulns


def cmd_list(args) -> int:
    with _store(args) as store:
        vulns = _filtered(args, store)
    if args.format == "json":
        print(json.dumps([v.to_dict() for v in vulns], indent=2))
        return 0
    if not vulns:
        print("No vulnerabilities in the store. Run `fetch` or `load-sample` first.")
        return 0
    print(f"{'CVE':<18} {'CVSS':<6} {'KEV':<4} {'EPSS':<7} {'Score':<6} Priority")
    print("-" * 70)
    for v in vulns:
        epss = f"{v.epss:.3f}" if v.epss is not None else "-"
        score = f"{v.triage_score:.1f}" if v.triage_score is not None else "-"
        print(
            f"{v.cve_id:<18} {str(v.cvss_score):<6} "
            f"{'YES' if v.kev else 'no':<4} {epss:<7} {score:<6} "
            f"{v.triage_priority or '-'}"
        )
    print(f"{len(vulns)} vulnerabilities")
    return 0


def _print_detail(v: Vulnerability, entries: list) -> None:
    result = triage(v, watchlist_match=wl.is_watched(v, entries))
    print(f"{v.cve_id} — {v.title}")
    print(f"  CVSS: {v.cvss_score} ({v.cvss_severity})   "
          f"KEV: {'yes' if v.kev else 'no'}   "
          f"EPSS: {v.epss} (percentile {v.epss_percentile})")
    print(f"  Published: {v.published}   CWE: {', '.join(v.cwe_ids) or 'none'}")
    print(f"  Triage: {result.score}/100 ({result.priority}) — "
          + ", ".join(f"{k}={x}" for k, x in result.breakdown.items()))
    for reason in result.reasons:
        print(f"    - {reason}")
    if v.attack_techniques:
        print("  MITRE ATT&CK:")
        for t in v.attack_techniques:
            print(f"    - {t.technique_id} {t.name} ({t.tactic})")
    if v.iocs:
        print("  IoCs:")
        for ioc in v.iocs:
            print(f"    - [{ioc.kind}] {ioc.value} (from {ioc.source})")
    if v.references:
        print("  References:")
        for ref in v.references[:5]:
            print(f"    - {ref}")
    if v.is_sample:
        print("  NOTE: sample data — not live intelligence.")


def cmd_show(args) -> int:
    with _store(args) as store:
        v = store.get(args.cve_id)
    if v is None:
        print(f"{args.cve_id} is not in the store.", file=sys.stderr)
        return 1
    entries = _watchlist(args)
    _enrich(v, entries)
    _print_detail(v, entries)
    return 0


def cmd_triage(args) -> int:
    with _store(args) as store:
        v = store.get(args.cve_id)
    if v is None:
        print(f"{args.cve_id} is not in the store.", file=sys.stderr)
        return 1
    entries = _watchlist(args)
    _enrich(v, entries)
    result = triage(v, watchlist_match=wl.is_watched(v, entries))
    print(f"{v.cve_id}: triage {result.score}/100 — {result.priority}")
    print("Breakdown: " + ", ".join(f"{k}={x}" for k, x in result.breakdown.items()))
    for reason in result.reasons:
        print(f"  - {reason}")
    steps, source = plan_for(v, generate=args.generate)
    if args.generate and source == "template":
        print("NOTE: DeepSeek generation unavailable (no DEEPSEEK_API_KEY) — using the template plan.")
    print(f"Remediation plan (source: {source}):")
    for step in steps:
        print(f"  [{step.phase}] {step.text}")
    return 0


def cmd_watchlist(args) -> int:
    path = getattr(args, "watchlist", None) or DEFAULT_WATCHLIST
    entries = wl.load_watchlist(path)
    if args.action == "list":
        if not entries:
            print(f"No watchlist entries. Copy data/watchlist.example.json to {path} to start.")
            return 0
        for e in entries:
            print(f"- {e.label()}" + (f"  ({e.note})" if e.note else ""))
        return 0
    if args.action == "add":
        if not args.vendor or not args.product:
            print("watchlist add needs --vendor and --product.", file=sys.stderr)
            return 1
        from .models import WatchlistEntry

        entries = wl.add_entry(entries, WatchlistEntry(args.vendor, args.product, args.version, args.note or ""))
        wl.save_watchlist(path, entries)
        print(f"Added {args.vendor}:{args.product} to {path}.")
        return 0
    if args.action == "remove":
        if not args.vendor or not args.product:
            print("watchlist remove needs --vendor and --product.", file=sys.stderr)
            return 1
        entries = wl.remove_entry(entries, args.vendor, args.product)
        wl.save_watchlist(path, entries)
        print(f"Removed {args.vendor}:{args.product} from {path}.")
        return 0
    return 1


def cmd_export(args) -> int:
    with _store(args) as store:
        vulns = _filtered(args, store)
    if args.format == "csv":
        n = export_csv(vulns, args.output)
    else:
        n = export_json(vulns, args.output)
    print(f"Exported {n} vulnerabilities to {args.output} ({args.format}).")
    return 0


def cmd_analytics(args) -> int:
    with _store(args) as store:
        vulns = _filtered(args, store)
    posture = risk_posture(vulns)
    print(f"Total vulnerabilities: {posture['total']}")
    print(f"KEV (known exploited): {posture['kev_count']} ({posture['kev_pct']}%)")
    print(f"Critical/High priority: {posture['critical_or_high']}")
    print("By severity:")
    for k, n in posture["by_severity"].items():
        print(f"  {k}: {n}")
    print("By priority:")
    for k, n in posture["by_priority"].items():
        print(f"  {k}: {n}")
    print("EPSS buckets:")
    for k, n in posture["epss_buckets"].items():
        print(f"  {k}: {n}")
    print("Top CWEs:")
    for item in posture["top_cwes"][:5]:
        print(f"  {item['cwe']}: {item['count']}")
    return 0


def cmd_serve(args) -> int:
    os.environ["THREAT_INTEL_DB"] = args.db
    os.environ["THREAT_INTEL_WATCHLIST"] = getattr(args, "watchlist", None) or DEFAULT_WATCHLIST
    import uvicorn

    print(f"Serving dashboard at http://{args.host}:{args.port} (Ctrl+C to stop)")
    uvicorn.run("threat_intel_hub.api:app", host=args.host, port=args.port)
    return 0


# ---------------------------------------------------------------- parser --
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threat-intel-hub",
        description="AI-assisted Threat Intelligence Platform (deterministic triage over NVD / CISA KEV / FIRST EPSS).",
    )
    parser.add_argument("--db", default=DEFAULT_DB, help="SQLite database path")
    parser.add_argument("--watchlist", default=DEFAULT_WATCHLIST, help="Watchlist JSON path")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("load-sample", help="Load the 12 sample CVEs into the store")
    p.set_defaults(func=cmd_load_sample)

    p = sub.add_parser("fetch", help="Fetch live data from NVD / CISA KEV / FIRST EPSS")
    p.add_argument("--kev", action="store_true", help="Fetch the CISA KEV catalog")
    p.add_argument("--epss", action="store_true", help="Fetch EPSS scores for stored CVEs")
    p.add_argument("--cve", help="Fetch one CVE from NVD, e.g. CVE-2024-21893")
    p.add_argument("--limit", type=int, default=0, help="Fetch the N most recent CVEs from NVD")
    p.set_defaults(func=cmd_fetch)

    p = sub.add_parser("list", help="List stored vulnerabilities")
    p.add_argument("--severity", choices=["critical", "high", "medium", "low"])
    p.add_argument("--kev-only", action="store_true")
    p.add_argument("--watchlist-only", action="store_true")
    p.add_argument("--min-epss", type=float)
    p.add_argument("--format", choices=["table", "json"], default="table")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("show", help="Show one CVE in detail")
    p.add_argument("cve_id")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("triage", help="Triage one CVE and print its remediation plan")
    p.add_argument("cve_id")
    p.add_argument("--generate", action="store_true", help="Generate the plan with DeepSeek (needs DEEPSEEK_API_KEY)")
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("watchlist", help="Manage the watchlist")
    p.add_argument("action", choices=["add", "remove", "list"])
    p.add_argument("--vendor")
    p.add_argument("--product")
    p.add_argument("--version")
    p.add_argument("--note")
    p.set_defaults(func=cmd_watchlist)

    p = sub.add_parser("export", help="Export vulnerabilities to CSV or JSON")
    p.add_argument("--format", choices=["csv", "json"], required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--severity", choices=["critical", "high", "medium", "low"])
    p.add_argument("--kev-only", action="store_true")
    p.add_argument("--watchlist-only", action="store_true")
    p.add_argument("--min-epss", type=float)
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("analytics", help="Show risk-posture analytics")
    p.add_argument("--watchlist-only", action="store_true")
    p.add_argument("--severity", choices=["critical", "high", "medium", "low"])
    p.add_argument("--kev-only", action="store_true")
    p.add_argument("--min-epss", type=float)
    p.set_defaults(func=cmd_analytics)

    p = sub.add_parser("serve", help="Serve the web dashboard + API")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.set_defaults(func=cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # export/analytics share the list filter args
    for name in ("severity", "kev_only", "watchlist_only", "min_epss"):
        if not hasattr(args, name):
            setattr(args, name, False if name.endswith("only") else None)
    return args.func(args)
