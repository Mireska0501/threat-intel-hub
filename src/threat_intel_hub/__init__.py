"""threat-intel-hub — AI-assisted Threat Intelligence Platform.

Deterministic triage over real public feeds (NVD, CISA KEV, FIRST EPSS,
curated MITRE ATT&CK subset). No ML model; optional DeepSeek generation.
"""

from .models import IoC, TriageResult, Vulnerability, WatchlistEntry

__all__ = ["IoC", "TriageResult", "Vulnerability", "WatchlistEntry"]
__version__ = "0.1.0"
