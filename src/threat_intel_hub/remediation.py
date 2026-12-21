"""Remediation plans: template-based by default, optional DeepSeek generation.

The template plans are data-driven: each CWE family maps to four phases
(patch, workaround, detect, verify). Templates never invent a patch
version — where a real version is needed, the step says to take it from
the vendor advisory linked in the CVE references.

The optional DeepSeek generator (model deepseek-flash) is stdlib-only
(urllib) and talks to DeepSeek's OpenAI-compatible endpoint. The API key
comes ONLY from the DEEPSEEK_API_KEY environment variable; without it the
template plan is used and the caller is told so. The generator prompt is
grounded in the CVE's own data (ID, description, CVSS, CWE, references)
and instructs the model to cite the CVE ID and to say "not stated in the
CVE" rather than invent a patch version. API use is paid.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from .models import RemediationStep, Vulnerability

DEFAULT_BASE_URL = "https://api.deepseek.com"
DEFAULT_MODEL = "deepseek-flash"  # DeepSeek-V4.1-Flash-1214


class DeepSeekError(Exception):
    """Raised when the DeepSeek API call fails."""


# CWE families -> (family name, patch, workaround, detect, verify).
# "DEFAULT" is used when no CWE family matches.
TEMPLATES: dict[str, dict[str, str]] = {
    "DEFAULT": {
        "family": "General",
        "patch": "Apply the vendor patch or upgrade to the fixed version named in the vendor advisory linked from the CVE references. If no fixed version is published yet, track the advisory.",
        "workaround": "Restrict access to the affected component (network segmentation, firewall rules, disable the feature) until a patch is available.",
        "detect": "Check logs for the affected component and review the CVE references for published detection guidance.",
        "verify": "After patching, confirm the fixed version is running and re-run your scanner to confirm the CVE no longer flags.",
    },
    "CWE-79": {
        "family": "Cross-Site Scripting (XSS)",
        "patch": "Upgrade to the fixed version named in the vendor advisory; ensure output encoding is applied to all user-controlled data rendered in pages.",
        "workaround": "Deploy a Content Security Policy (CSP) and enable the browser XSS filter as a temporary mitigation; do not rely on it as a fix.",
        "detect": "Search web logs and WAF logs for script tags, event-handler attributes and encoded payloads in request parameters.",
        "verify": "Re-test the reported input vector after patching and confirm the payload is neutralised.",
    },
    "CWE-89": {
        "family": "SQL Injection",
        "patch": "Upgrade to the fixed version named in the vendor advisory; use parameterised queries / prepared statements for all database access.",
        "workaround": "Put the application behind a WAF rule blocking SQL metacharacters in the affected parameter; restrict the database account to least privilege.",
        "detect": "Review database and application logs for SQL error messages, UNION/SELECT patterns and unusual query volume.",
        "verify": "Re-run the injection probe after patching and confirm the query is parameterised.",
    },
    "CWE-20": {
        "family": "Improper Input Validation",
        "patch": "Upgrade to the fixed version named in the vendor advisory; validate all inputs server-side (allowlist, type, length, range).",
        "workaround": "Add strict input validation at the reverse proxy / WAF for the affected endpoint.",
        "detect": "Look for malformed or oversized inputs in application logs around the affected endpoint.",
        "verify": "Send the original malformed input again after patching and confirm it is rejected.",
    },
    "CWE-22": {
        "family": "Path Traversal",
        "patch": "Upgrade to the fixed version named in the vendor advisory; canonicalise paths and enforce that resolved paths stay inside the intended directory.",
        "workaround": "Block ../ and encoded traversal sequences at the WAF/reverse proxy for the affected endpoint.",
        "detect": "Search access logs for ../, %2e%2e and absolute-path probes.",
        "verify": "Attempt the traversal again after patching and confirm access is denied.",
    },
    "CWE-78": {
        "family": "OS Command Injection",
        "patch": "Upgrade to the fixed version named in the vendor advisory; replace shell calls with direct API/library calls and never pass user input to a shell.",
        "workaround": "Restrict network access to the affected service and disable the vulnerable feature if possible.",
        "detect": "Check process and shell logs for unexpected commands, especially chained commands (;, &&, |, $()).",
        "verify": "Re-test the injection vector after patching and confirm no command executes.",
    },
    "CWE-94": {
        "family": "Code Injection",
        "patch": "Upgrade to the fixed version named in the vendor advisory; never evaluate user-controlled data as code.",
        "workaround": "Isolate the affected service, restrict its network egress, and disable the vulnerable endpoint.",
        "detect": "Look for unexpected processes, new files and outbound connections from the affected host.",
        "verify": "Re-test the injection vector after patching and confirm the payload does not execute.",
    },
    "CWE-119": {
        "family": "Memory Corruption",
        "patch": "Upgrade to the fixed version named in the vendor advisory immediately — memory-corruption flaws in exposed services are routinely exploited.",
        "workaround": "Restrict access to the affected service (VPN / allowlist) and enable available exploit mitigations (ASLR, DEP, stack canaries).",
        "detect": "Monitor for service crashes, restarts and anomalous traffic to the affected service.",
        "verify": "Confirm the patched build is running and re-scan the service.",
    },
    "CWE-269": {
        "family": "Privilege Escalation",
        "patch": "Upgrade to the fixed version named in the vendor advisory; review privilege boundaries and remove unnecessary admin rights.",
        "workaround": "Restrict who can reach the affected component and audit privileged accounts.",
        "detect": "Audit privilege changes, new admin accounts and sudo/su usage on affected hosts.",
        "verify": "Attempt the escalation path after patching and confirm it fails; re-audit privileges.",
    },
    "CWE-287": {
        "family": "Authentication Bypass",
        "patch": "Upgrade to the fixed version named in the vendor advisory; enforce authentication on every path to the protected resource.",
        "workaround": "Put the affected service behind an authenticating reverse proxy / VPN and block unauthenticated access.",
        "detect": "Review auth logs for logins without credentials, unusual session creation and access to admin paths.",
        "verify": "Attempt unauthenticated access after patching and confirm it is rejected; force password/session rotation if compromise is suspected.",
    },
    "CWE-400": {
        "family": "Denial of Service (Resource Exhaustion)",
        "patch": "Upgrade to the fixed version named in the vendor advisory; apply the vendor's recommended limits (timeouts, request size, connection caps).",
        "workaround": "Add rate limiting and connection limits at the load balancer / reverse proxy; enable auto-scaling if available.",
        "detect": "Monitor connection counts, request rates, CPU and memory on the affected service for spikes.",
        "verify": "Replay the abusive traffic pattern after patching and confirm the service stays responsive.",
    },
    "CWE-502": {
        "family": "Deserialization of Untrusted Data",
        "patch": "Upgrade to the fixed version named in the vendor advisory; never deserialize untrusted data; use signed/validated formats instead.",
        "workaround": "Block the deserialization endpoint at the network layer and restrict the service account's permissions.",
        "detect": "Look for serialized payloads in requests and unexpected object creation / code execution on the host.",
        "verify": "Send the original payload after patching and confirm it is rejected.",
    },
    "CWE-918": {
        "family": "Server-Side Request Forgery (SSRF)",
        "patch": "Upgrade to the fixed version named in the vendor advisory; validate and allowlist outbound URLs and block requests to internal/metadata addresses (e.g. 169.254.169.254).",
        "workaround": "Egress-filter the affected service so it cannot reach internal networks or cloud metadata endpoints.",
        "detect": "Review outbound request logs from the affected service for internal IPs and metadata endpoints.",
        "verify": "Attempt an SSRF to an internal address after patching and confirm it is blocked.",
    },
    "CWE-434": {
        "family": "Unrestricted File Upload",
        "patch": "Upgrade to the fixed version named in the vendor advisory; validate file type by content, store uploads outside the web root and never execute them.",
        "workaround": "Disable uploads or restrict them to authenticated, trusted users until patched.",
        "detect": "Check upload directories for unexpected executables/scripts and review upload logs.",
        "verify": "Attempt to upload an executable after patching and confirm it is rejected or stored inert.",
    },
    "CWE-798": {
        "family": "Hard-coded Credentials",
        "patch": "Upgrade to the fixed version named in the vendor advisory; rotate every credential that was hard-coded and move secrets to a vault.",
        "workaround": "Restrict network access to the affected service and rotate the exposed credentials immediately.",
        "detect": "Search logs and code for the hard-coded credential and audit logins that used it.",
        "verify": "Confirm the old credential no longer works and the new one is stored in a vault.",
    },
    "CWE-862": {
        "family": "Missing Authorization",
        "patch": "Upgrade to the fixed version named in the vendor advisory; enforce authorization checks on every privileged operation.",
        "workaround": "Restrict access to the affected endpoints to trusted networks/users until patched.",
        "detect": "Audit access logs for low-privilege users reaching privileged endpoints.",
        "verify": "Attempt the privileged action as a low-privilege user after patching and confirm it is denied.",
    },
    "CWE-306": {
        "family": "Missing Authentication for Critical Function",
        "patch": "Upgrade to the fixed version named in the vendor advisory; require authentication for the critical function.",
        "workaround": "Block unauthenticated access to the affected endpoint at the network layer.",
        "detect": "Review logs for unauthenticated calls to the critical function.",
        "verify": "Call the function without credentials after patching and confirm it is rejected.",
    },
}


def family_for_cwe(cwe_ids: list[str]) -> str:
    """Return the first CWE with a template, else 'DEFAULT'."""
    for cwe in cwe_ids or []:
        if cwe in TEMPLATES:
            return cwe
    return "DEFAULT"


def template_plan(vuln: Vulnerability) -> list[RemediationStep]:
    """Build a template remediation plan for a vulnerability."""
    key = family_for_cwe(vuln.cwe_ids)
    tpl = TEMPLATES[key]
    steps = [
        RemediationStep("patch", tpl["patch"]),
        RemediationStep("workaround", tpl["workaround"]),
        RemediationStep("detect", tpl["detect"]),
        RemediationStep("verify", tpl["verify"]),
    ]
    return steps


def plan_family(vuln: Vulnerability) -> str:
    return TEMPLATES[family_for_cwe(vuln.cwe_ids)]["family"]


def _deepseek_prompt(vuln: Vulnerability, template: list[RemediationStep]) -> str:
    refs = "\n".join(f"- {r}" for r in vuln.references[:5]) or "- none listed"
    return (
        "You are a security analyst writing a short remediation plan. "
        f"Use ONLY the facts below about {vuln.cve_id}. Cite the CVE ID. "
        "If a fixed version is not stated below, say 'not stated in the CVE' — "
        "never invent a patch version, package name or command.\n\n"
        f"CVE: {vuln.cve_id}\n"
        f"CVSS: {vuln.cvss_score} ({vuln.cvss_severity})\n"
        f"CWE: {', '.join(vuln.cwe_ids) or 'not stated'}\n"
        f"Description: {vuln.description}\n"
        f"References:\n{refs}\n\n"
        "Draft plan (template to improve, keep it short):\n"
        + "\n".join(f"- [{s.phase}] {s.text}" for s in template)
        + "\n\nReturn four short sections: Patch, Workaround, Detect, Verify. "
        "Keep each section to 1-2 sentences."
    )


def generate_plan(
    vuln: Vulnerability,
    api_key: str | None = None,
    base_url: str = DEFAULT_BASE_URL,
    model: str = DEFAULT_MODEL,
    timeout: int = 60,
) -> tuple[list[RemediationStep], str]:
    """Generate a remediation plan with DeepSeek.

    Returns (steps, source) where source is "deepseek" or "template".
    Raises DeepSeekError on API failure — callers should fall back to the
    template plan. The key comes from the argument or DEEPSEEK_API_KEY.
    """
    key = api_key or os.environ.get("DEEPSEEK_API_KEY")
    if not key:
        raise DeepSeekError(
            "No DeepSeek API key. Set DEEPSEEK_API_KEY to use generation; "
            "otherwise the template plan is used."
        )
    template = template_plan(vuln)
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": "You write short, grounded remediation plans. Never invent patch versions."},
            {"role": "user", "content": _deepseek_prompt(vuln, template)},
        ],
        "temperature": 0.2,
    }
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/v1/chat/completions",
        data=json.dumps(payload).encode(),
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:300]
        raise DeepSeekError(f"DeepSeek API HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise DeepSeekError(f"DeepSeek API request failed: {exc.reason}") from exc
    try:
        text = body["choices"][0]["message"]["content"].strip()
    except (KeyError, IndexError, TypeError) as exc:
        raise DeepSeekError(f"Unexpected DeepSeek response: {body!r}"[:300]) from exc
    steps = parse_generated_plan(text)
    return steps, "deepseek"


def parse_generated_plan(text: str) -> list[RemediationStep]:
    """Parse generated plan text into phases. Falls back to one step per line."""
    phases = ("patch", "workaround", "detect", "verify")
    steps: list[RemediationStep] = []
    current: str | None = None
    buf: list[str] = []

    def flush() -> None:
        nonlocal buf, current
        if current and buf:
            steps.append(RemediationStep(current, " ".join(buf).strip()))
        buf = []

    for line in text.splitlines():
        stripped = line.strip().lstrip("-* ").strip()
        lowered = stripped.lower()
        matched = None
        for phase in phases:
            if lowered.startswith(phase) and (
                len(lowered) == len(phase) or lowered[len(phase)] in ":.-"
            ):
                matched = phase
                break
        if matched:
            flush()
            current = matched
            rest = stripped[len(matched):].lstrip(":.- ").strip()
            if rest:
                buf.append(rest)
        elif stripped:
            buf.append(stripped)
    flush()
    if not steps:
        steps = [RemediationStep("patch", text.strip()[:1000])]
    return steps


def plan_for(
    vuln: Vulnerability, generate: bool = False
) -> tuple[list[RemediationStep], str]:
    """Return (steps, source). Source is 'template' unless generation succeeds."""
    if not generate:
        return template_plan(vuln), "template"
    try:
        return generate_plan(vuln)
    except DeepSeekError:
        return template_plan(vuln), "template"
