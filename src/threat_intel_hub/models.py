"""Data models for threat-intel-hub.

Plain dataclasses only — no ORM, no network. A Vulnerability is one CVE
enriched with KEV membership, EPSS score, triage result, ATT&CK techniques
and extracted IoCs.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class IoC:
    """A single indicator of compromise extracted from text."""

    kind: str  # "ipv4" | "domain" | "url" | "md5" | "sha1" | "sha256"
    value: str
    source: str  # where it was found, e.g. "description" or "reference:<url>"


@dataclass
class AttackTechnique:
    """One MITRE ATT&CK technique (curated subset — see data/techniques.json)."""

    technique_id: str  # e.g. "T1059.007"
    name: str
    tactic: str
    description: str = ""


@dataclass
class RemediationStep:
    """One step of a remediation plan."""

    phase: str  # "patch" | "workaround" | "detect" | "verify"
    text: str


@dataclass
class TriageResult:
    """Deterministic triage outcome — rule-based, not an ML model."""

    score: float
    priority: str  # Critical | High | Medium | Low
    breakdown: dict  # {"cvss": x, "kev": x, "epss": x, "watchlist": x}
    reasons: list[str] = field(default_factory=list)


@dataclass
class Vulnerability:
    """One CVE with enrichment. Scores are None until enrichment runs."""

    cve_id: str
    title: str
    description: str
    cvss_score: float | None = None
    cvss_severity: str | None = None
    cwe_ids: list[str] = field(default_factory=list)
    published: str | None = None  # ISO date, e.g. "2023-12-10"
    references: list[str] = field(default_factory=list)
    kev: bool = False
    kev_date_added: str | None = None
    epss: float | None = None
    epss_percentile: float | None = None
    triage_score: float | None = None
    triage_priority: str | None = None
    attack_techniques: list[AttackTechnique] = field(default_factory=list)
    iocs: list[IoC] = field(default_factory=list)
    is_sample: bool = False

    def to_dict(self) -> dict:
        return {
            "cve_id": self.cve_id,
            "title": self.title,
            "description": self.description,
            "cvss_score": self.cvss_score,
            "cvss_severity": self.cvss_severity,
            "cwe_ids": self.cwe_ids,
            "published": self.published,
            "references": self.references,
            "kev": self.kev,
            "kev_date_added": self.kev_date_added,
            "epss": self.epss,
            "epss_percentile": self.epss_percentile,
            "triage_score": self.triage_score,
            "triage_priority": self.triage_priority,
            "attack_techniques": [
                {
                    "technique_id": t.technique_id,
                    "name": t.name,
                    "tactic": t.tactic,
                }
                for t in self.attack_techniques
            ],
            "iocs": [
                {"kind": i.kind, "value": i.value, "source": i.source}
                for i in self.iocs
            ],
            "is_sample": self.is_sample,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Vulnerability":
        return cls(
            cve_id=data["cve_id"],
            title=data.get("title", data["cve_id"]),
            description=data.get("description", ""),
            cvss_score=data.get("cvss_score"),
            cvss_severity=data.get("cvss_severity"),
            cwe_ids=list(data.get("cwe_ids", [])),
            published=data.get("published"),
            references=list(data.get("references", [])),
            kev=bool(data.get("kev", False)),
            kev_date_added=data.get("kev_date_added"),
            epss=data.get("epss"),
            epss_percentile=data.get("epss_percentile"),
            triage_score=data.get("triage_score"),
            triage_priority=data.get("triage_priority"),
            is_sample=bool(data.get("is_sample", False)),
        )


@dataclass
class WatchlistEntry:
    """One watched technology: a vendor/product pair, optionally a version."""

    vendor: str
    product: str
    version: str | None = None
    note: str = ""

    def label(self) -> str:
        base = f"{self.vendor}:{self.product}"
        return f"{base} {self.version}" if self.version else base

    def to_dict(self) -> dict:
        return {
            "vendor": self.vendor,
            "product": self.product,
            "version": self.version,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "WatchlistEntry":
        return cls(
            vendor=data["vendor"],
            product=data["product"],
            version=data.get("version"),
            note=data.get("note", ""),
        )
