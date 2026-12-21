"""MITRE ATT&CK enrichment from the curated local data files.

Loads data/attack_mapping.json (CWE -> technique IDs) and
data/techniques.json (technique details). This is a curated subset, not
the full ATT&CK STIX dataset — the README explains how to extend it.
"""

from __future__ import annotations

import json
from pathlib import Path

from .models import AttackTechnique, Vulnerability

DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"


def _load_json(name: str) -> dict:
    with open(DATA_DIR / name, encoding="utf-8") as fh:
        return json.load(fh)


def load_mapping() -> dict[str, list[str]]:
    return _load_json("attack_mapping.json").get("mappings", {})


def load_techniques() -> dict[str, AttackTechnique]:
    techniques: dict[str, AttackTechnique] = {}
    for item in _load_json("techniques.json").get("techniques", []):
        techniques[item["technique_id"]] = AttackTechnique(
            technique_id=item["technique_id"],
            name=item["name"],
            tactic=item["tactic"],
            description=item.get("description", ""),
        )
    return techniques


def enrich_attack(vuln: Vulnerability) -> Vulnerability:
    """Attach ATT&CK techniques to a vulnerability based on its CWEs."""
    mapping = load_mapping()
    techniques = load_techniques()
    seen: set[str] = set()
    result: list[AttackTechnique] = []
    for cwe in vuln.cwe_ids or []:
        for technique_id in mapping.get(cwe, []):
            if technique_id in techniques and technique_id not in seen:
                seen.add(technique_id)
                result.append(techniques[technique_id])
    vuln.attack_techniques = result
    return vuln
