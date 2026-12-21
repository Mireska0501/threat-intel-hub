"""IoC extraction from CVE descriptions and references.

Regex-based, stdlib only. Extracts IPv4 addresses, domains, URLs and
MD5/SHA1/SHA256 hashes. Results are typed and carry their source so a
reader can always check where an indicator came from. Private/reserved
IP ranges and the example domains (example.com, *.example.*) are excluded
— they are documentation placeholders, not indicators.
"""

from __future__ import annotations

import ipaddress
import re

from .models import IoC

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"\bhttps?://[^\s\"'<>)\]]+")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|xyz|ru|cn|info|biz|dev|app|online|top|club|site)\b"
)
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")

_EXAMPLE_TLDS = (".example", ".test", ".invalid", ".localhost")


def _is_public_ipv4(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global and not ip.is_reserved and not ip.is_multicast


def _is_example_domain(value: str) -> bool:
    lowered = value.lower()
    return any(lowered.endswith(tld) for tld in _EXAMPLE_TLDS) or lowered.startswith(
        "example."
    )


def extract_iocs(text: str, source: str) -> list[IoC]:
    """Extract IoCs from one block of text. Returns deduplicated IoCs."""
    found: dict[tuple[str, str], IoC] = {}

    def add(kind: str, value: str) -> None:
        key = (kind, value.lower() if kind == "domain" else value)
        if key not in found:
            found[key] = IoC(kind=kind, value=value, source=source)

    for url in _URL_RE.findall(text or ""):
        add("url", url.rstrip(".,;"))

    for candidate in _IPV4_RE.findall(text or ""):
        if _is_public_ipv4(candidate):
            add("ipv4", candidate)

    for candidate in _DOMAIN_RE.findall(text or ""):
        if not _is_example_domain(candidate):
            add("domain", candidate.lower())

    for candidate in _SHA256_RE.findall(text or ""):
        add("sha256", candidate.lower())
    for candidate in _SHA1_RE.findall(text or ""):
        add("sha1", candidate.lower())
    for candidate in _MD5_RE.findall(text or ""):
        add("md5", candidate.lower())

    return list(found.values())


def extract_from_vulnerability(description: str, references: list[str]) -> list[IoC]:
    """Extract IoCs from a CVE description plus its reference URLs."""
    iocs = extract_iocs(description, "description")
    seen = {(i.kind, i.value) for i in iocs}
    for ref in references or []:
        for ioc in extract_iocs(ref, f"reference:{ref}"):
            if (ioc.kind, ioc.value) not in seen:
                seen.add((ioc.kind, ioc.value))
                iocs.append(ioc)
    return iocs
